package investigation

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/reporting"
	"github.com/earendel-dev/guard/core/vault"
)

func (s *Service) ExportAISummaryUsing(parent context.Context, expectedCaseID string, choose func() (string, error)) (string, error) {
	ctx, done, err := s.sourceTask(parent, "EXPORTING_CASE", false)
	if err != nil {
		return "", err
	}
	defer done()
	s.mu.Lock()
	root, signature, key, selected := s.casePath, s.savedSignature, s.savedKeyPath, s.latest
	keyRoot := s.config.KeyRoot
	s.mu.Unlock()
	if root == "" || selected == nil || expectedCaseID == "" || selected.CaseID != expectedCaseID {
		return "", errors.New("selected case changed or is unavailable")
	}
	if signature == "" {
		if keyRoot == "" || filepath.Base(root) != expectedCaseID {
			return "", errors.New("selected case key unavailable")
		}
		key = filepath.Join(keyRoot, expectedCaseID+".key")
	}
	id, pinned, err := vault.SignedCaseIdentity(root)
	if err != nil || id != expectedCaseID || signature != "" && signature != pinned {
		return "", errors.New("selected case could not be verified")
	}
	destination, err := choose()
	if err != nil || destination == "" {
		return "", err
	}
	opened, report, err := openAuthenticatedReport(ctx, root, key)
	if err != nil || report.CaseID != expectedCaseID || opened.ManifestSignature() != pinned {
		return "", errors.New("selected report could not be verified")
	}
	if !strings.EqualFold(filepath.Ext(destination), ".txt") {
		return "", errors.New("summary destination must have a .txt extension")
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(destination))
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(opened.Root, dir)
	if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("choose a destination outside the signed case")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	output, err := os.OpenFile(filepath.Join(dir, filepath.Base(destination)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	_, err = output.WriteString(reporting.AISummary(report))
	if err = errors.Join(err, output.Close()); err != nil {
		return "", err
	}
	return destination, nil
}

// ExportCaseUsing pins the report's signed case before asking for a destination.
// An empty destination is cancellation.
func (s *Service) ExportCaseUsing(parent context.Context, choose func(caseID string) (string, error)) (string, error) {
	ctx, done, err := s.sourceTask(parent, "EXPORTING_CASE", false)
	if err != nil {
		return "", err
	}
	defer done()
	s.mu.Lock()
	root, signature, report := s.casePath, s.savedSignature, s.latest
	s.mu.Unlock()
	if root == "" || report == nil {
		return "", errors.New("no completed case")
	}
	caseID, currentSignature, err := vault.SignedCaseIdentity(root)
	if err != nil {
		return "", err
	}
	if caseID != report.CaseID || (signature != "" && currentSignature != signature) {
		return "", errors.New("selected case inventory changed before export")
	}
	destination, err := choose(caseID)
	if err != nil || destination == "" {
		return "", err
	}
	if err = vault.ExportPinnedContext(ctx, root, destination, caseID, currentSignature); err != nil {
		return "", err
	}
	return destination, nil
}

// ExportLogCaseUsing exports the verified log selection rather than the filtered view.
// The selection must still be active when confirmation returns.
func (s *Service) ExportLogCaseUsing(parent context.Context, choose func(caseID string) (string, error)) (string, error) {
	ctx, done, err := s.sourceTask(parent, "EXPORTING_CASE", false)
	if err != nil {
		return "", err
	}
	defer done()
	s.mu.Lock()
	snapshot, epoch := s.logs, s.logEpoch
	s.mu.Unlock()
	if snapshot == nil || !time.Now().Before(snapshot.expires) {
		return "", errors.New("log view expired or no verified case selected")
	}
	if snapshot.pending {
		return "", errors.New("unfinalized journal inspection cannot export a verified complete case")
	}
	destination, err := choose(snapshot.caseID)
	if err != nil || destination == "" {
		return "", err
	}
	s.mu.Lock()
	valid := s.logEpoch == epoch && s.logs != nil && time.Now().Before(snapshot.expires)
	s.mu.Unlock()
	if !valid {
		return "", errors.New("log selection changed or expired before export")
	}
	if err = vault.ExportPinnedContext(ctx, snapshot.root, destination, snapshot.caseID, snapshot.signature); err != nil {
		return "", err
	}
	return destination, nil
}
