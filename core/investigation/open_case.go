package investigation

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

// OpenSavedCase authenticates a historical report without rerunning any analyzer.
// A failed or cancelled selection leaves the current case and trust latch intact.
func (s *Service) OpenSavedCase(parent context.Context, root, key string) (string, error) {
	ctx, done, err := s.sourceTask(parent, "OPENING_SAVED_CASE", false)
	if err != nil {
		return "", err
	}
	defer done()
	opened, report, err := openAuthenticatedReport(ctx, root, key)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.latest = &report
	s.casePath = opened.Root
	s.savedSignature = opened.ManifestSignature()
	s.savedKeyPath = key
	return opened.ID, nil
}

func openAuthenticatedReport(ctx context.Context, root, key string) (*vault.Vault, model.Report, error) {
	var report model.Report
	if root == "" || key == "" {
		return nil, report, errors.New("case directory and owner key are required")
	}
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, report, err
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return nil, report, err
	}
	opened, err := vault.OpenContext(ctx, root, key)
	if err != nil {
		return nil, report, err
	}
	raw, err := opened.ReadVerified("audit.jsonl")
	if err != nil {
		return nil, report, err
	}
	if _, err = audit.Parse(raw); err != nil {
		return nil, report, err
	}
	raw, err = opened.ReadVerified("report.json")
	if err != nil {
		return nil, report, err
	}
	if json.Unmarshal(raw, &report) != nil || report.Schema != 1 || report.CaseID != opened.ID {
		return nil, report, errors.New("saved report identity/schema rejected")
	}
	if report.Device == nil || report.Host == nil || report.Checks == nil || report.Findings == nil {
		return nil, report, errors.New("saved report required inventory missing")
	}
	if err = ctx.Err(); err != nil {
		return nil, report, err
	}
	return opened, report, nil
}
