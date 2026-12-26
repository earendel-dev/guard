package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/earendel-dev/guard/core/buildinfo"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

const preservingInterrupted = "PRESERVING_INTERRUPTED_CASE"

// PreserveInterruptedCase creates a signed encrypted receipt of recovered files.
func PreserveInterruptedCase(parent context.Context, c Config, source, key string, consent bool) (*model.Report, string, error) {
	if !consent || source == "" || key == "" {
		return nil, "", errors.New("an interrupted case, its owner key and recovery consent are required")
	}
	return runGuardedOffline(parent, c, preservingInterrupted, func(ctx context.Context) (report *model.Report, path string, resultErr error) {
		if _, err := vault.InspectPendingAudit(source, key); err != nil {
			return nil, "", err
		}
		v, err := vault.New(c.EvidenceRoot, c.KeyRoot)
		if err != nil {
			return nil, "", err
		}
		log, err := v.NewAuditLog()
		if err != nil {
			return nil, v.Root, err
		}
		defer log.Close()
		logPath := filepath.Join(v.Root, "audit.pending")
		defer func() { finalizeOfflineTamper(ctx, v, log, logPath, &report, &path, &resultErr) }()
		if err := log.Append("recovery", v.ID, "STARTED"); err != nil {
			return nil, v.Root, err
		}
		const inventory = "pending.recovery.json"
		saved := &model.SavedInput{Format: "INTERRUPTED_CASE", OwnerConsent: consent, Inventory: inventory}
		report = &model.Report{Schema: 1, Version: buildinfo.Version, CaseID: v.ID, Started: time.Now().UTC(),
			Device: map[string]string{}, Host: map[string]any{"trust": "UNKNOWN"}, Findings: []model.Finding{},
			Acquisition: &model.Acquisition{Method: "RECOVERED_ENCRYPTED_CASE", Saved: saved,
				SideEffects: "Recovery reads the selected interrupted case and writes an encrypted copy."},
			Limitations: []string{"The original acquisition was interrupted. Individual files were authenticated and copied. Original capture completeness remains unknown."}}
		if scope := offlineScope(ctx); scope != nil {
			scope.report = report
		}
		defer func() { finalizeOfflineCancellation(ctx, v, report, log, logPath, &report, &path, &resultErr) }()
		if err := checkpointOfflineIntegrity(ctx); err != nil {
			return report, v.Root, err
		}
		receipt, recoveryErr := vault.CopyPendingEvidence(ctx, source, key, v)
		if receipt.CaseID == "" {
			return report, v.Root, recoveryErr
		}
		encoded, err := json.Marshal(receipt)
		if err == nil {
			err = v.Put(inventory, encoded)
		}
		if err != nil {
			return report, v.Root, errors.Join(recoveryErr, err)
		}
		for _, entry := range receipt.Recovered {
			saved.PreservedBytes += int64(entry.Size)
		}
		saved.PreservedFiles = len(receipt.Recovered)
		reason := fmt.Sprintf("Authenticated and recovered %d files. %d unreadable artifacts and %d other entries were skipped.",
			len(receipt.Recovered), len(receipt.Unreadable), receipt.IgnoredEntries)
		if recoveryErr != nil {
			reason = "Recovery did not reach the final verification step. Available output and the recovery receipt were retained."
		}
		report.Checks = []model.Check{
			{ID: "pending-encrypted-preservation", Status: "PARTIAL", Reason: reason, Tool: "guard-recovery", Artifact: inventory, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(encoded))},
			{ID: "pending-content-analysis", Status: "NOT_RUN", Reason: "The recovered files were preserved without content analysis.", Tool: "guard-recovery"},
		}
		if err := log.Append("recovery", v.ID, "PARTIAL"); err != nil {
			return report, v.Root, errors.Join(err, recoveryErr)
		}
		if err := ctx.Err(); err != nil {
			return report, v.Root, errors.Join(recoveryErr, err)
		}
		if err := finalizeOffline(ctx, v, report, log, logPath); err != nil {
			return report, v.Root, errors.Join(err, recoveryErr)
		}
		return report, v.Root, recoveryErr
	}, source)
}

func (s *Service) PreserveInterruptedCase(parent context.Context, source, key string, consent bool) (string, error) {
	if !consent {
		return "", errors.New("encrypted recovery consent is required")
	}
	return s.offlineSession(parent, preservingInterrupted, func(ctx context.Context) (*model.Report, string, error) {
		return PreserveInterruptedCase(ctx, s.config, source, key, consent)
	})
}
