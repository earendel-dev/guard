package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/buildinfo"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

func PreserveBackup(ctx context.Context, c Config, path, kind string, consent bool) (*model.Report, string, error) {
	return preserveBackup(ctx, c, path, kind, consent, false)
}

func preserveBackup(ctx context.Context, c Config, path, kind string, consent, scanImage bool) (*model.Report, string, error) {
	if !consent {
		return nil, "", errors.New("saved-data owner authorization required")
	}
	if !vault.SupportsBackupKind(kind) {
		return nil, "", errors.New("unsupported backup kind")
	}
	mode := "PRESERVING_BACKUP"
	if scanImage {
		mode = diskImageAnalysisMode
	}
	return runGuardedOffline(ctx, c, mode, func(ctx context.Context) (result *model.Report, resultPath string, resultErr error) {
		v, err := vault.New(c.EvidenceRoot, c.KeyRoot)
		if err != nil {
			return nil, "", err
		}
		resultPath = v.Root
		log, err := v.NewAuditLog()
		if err != nil {
			return nil, v.Root, err
		}
		defer log.Close()
		logPath := filepath.Join(v.Root, "audit.pending")
		defer func() { finalizeOfflineTamper(ctx, v, log, logPath, &result, &resultPath, &resultErr) }()
		if err = log.Append("backup-preservation", v.ID, "STARTED"); err != nil {
			return nil, v.Root, err
		}
		contentReason := "Opaque original preserved only; encrypted content is not decrypted, parsed or scanned"
		contentLimit := "Input encryption is unassessed; no password is requested and no content analysis is performed."
		method := "SAVED_FILE_PRESERVATION"
		sideEffects := "Preservation reads selected host-side input without issuing device commands."
		if kind == vault.IOSDiagnosticArchive {
			contentReason = "Archive member payloads are not analyzed"
			contentLimit = "Sysdiagnose inspection covers archive headers only. No content decryption, device health conclusion or spyware detection is performed."
		}
		if kind == vault.DiskImage {
			contentReason = "Disk image contents were not decrypted or scanned"
			contentLimit = "Only disk headers were eligible for inspection. File contents, encryption status and spyware were not assessed."
			if scanImage {
				method = diskImageAnalysisMethod
				contentLimit = "Raw byte scanning and supported filesystem checks have separate results. Encrypted content, deleted files and live phone state remain outside this check."
			}
		}
		if kind == vault.IOSBackupFolder {
			method = "SAVED_FOLDER_PRESERVATION"
			contentReason = "Folder members preserved as opaque bytes. Analysis was skipped."
			contentLimit = "The TAR preserves relative paths, member bytes and modification times. It uses private permissions and omits filesystem ownership, ACLs and extended attributes."
		}
		saved := &model.SavedInput{Format: kind, OwnerConsent: consent}
		r := &model.Report{Schema: 1, Version: buildinfo.Version, CaseID: v.ID, Started: time.Now().UTC(), Device: map[string]string{"source": kind}, Host: map[string]any{"trust": "UNKNOWN"}, Findings: []model.Finding{},
			Acquisition: &model.Acquisition{Method: method, SideEffects: sideEffects, Saved: saved}, Checks: []model.Check{
				{ID: "backup-content-analysis", Status: "NOT_RUN", Reason: contentReason, Tool: "guard-backup"},
				{ID: "live-acquisition", Status: "NOT_RUN", Reason: "Existing host input only; no device operations", Tool: "guard-backup"},
			}, Limitations: []string{"Preservation proves captured byte consistency only, not producer authenticity or whole-device completeness.", contentLimit}}
		if scope := offlineScope(ctx); scope != nil {
			scope.report = r
		}
		captureStarted := time.Now().UTC()
		var b vault.Backup
		var captureErr error
		var folderFiles int
		var folderBytes int64
		if kind == vault.IOSBackupFolder {
			b, folderFiles, folderBytes, captureErr = acquisition.CaptureIOSBackupFolder(ctx, path, v)
		} else {
			b, captureErr = acquisition.CaptureBackup(ctx, path, kind, v)
		}
		captureFinished := time.Now().UTC()
		raw, err := json.Marshal(b)
		if err == nil {
			err = v.Put("backup.json", raw)
		}
		if err != nil {
			return r, v.Root, errors.Join(captureErr, err)
		}
		saved.Inventory, saved.PreservedBytes = "backup.json", b.Size
		saved.Complete = captureErr == nil && b.Complete
		if saved.Complete {
			saved.PreservedFiles, saved.OriginalSHA256 = 1, b.SHA256
		}
		status, reason := "COMPLETED", "Exact opaque source bytes retained as encrypted ordered chunks; see backup.json"
		if kind == vault.IOSBackupFolder {
			saved.PreservedFiles, saved.PreservedBytes, saved.OriginalSHA256 = folderFiles, folderBytes, ""
			reason = "Selected folder preserved as an encrypted TAR. The ordered chunks and TAR hash are recorded in backup.json."
		}
		if captureErr != nil {
			status, reason = "INCOMPLETE", "Complete source was not preserved. Any captured prefix remains in the encrypted case."
		}
		r.Checks = append(r.Checks, model.Check{ID: "backup-preservation", Status: status, Reason: reason, Tool: "guard-backup", Artifact: saved.Inventory, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Started: &captureStarted, Finished: &captureFinished})
		if err = log.Append("backup-preservation", v.ID, status); err != nil {
			return r, v.Root, errors.Join(captureErr, err)
		}
		if kind == vault.IOSDiagnosticArchive {
			if err = recordDiagnosticInventory(ctx, v, r, log, b); err != nil {
				return r, v.Root, errors.Join(captureErr, err)
			}
			if captureErr == nil {
				captureErr = ctx.Err()
			}
		}
		if kind == vault.DiskImage {
			if err = recordDiskImageInventory(ctx, v, r, log, b); err != nil {
				return r, v.Root, errors.Join(captureErr, err)
			}
			if scanImage && captureErr == nil {
				if err = scanDiskImageFiles(ctx, c, v, r, log, b); err != nil {
					return r, v.Root, err
				}
				if err = scanDiskImageBytes(ctx, c, v, r, log, b, fmt.Sprintf("%x", sha256.Sum256(raw))); err != nil {
					return r, v.Root, err
				}
			}
			if captureErr == nil {
				captureErr = ctx.Err()
			}
		}
		// A cancelled capture may still seal its available encrypted prefix. The
		// integrity finalizer independently handles any latched trust failure.
		if captureErr != nil && ctx.Err() != nil {
			if scope := offlineScope(ctx); scope != nil && scope.tampered.Load() {
				return r, v.Root, captureErr
			}
			if err = finalizeCase(v, r, log, logPath, "backup-session"); err != nil {
				return r, v.Root, errors.Join(captureErr, err)
			}
			if scope := offlineScope(ctx); scope != nil {
				scope.finalized = true
			}
		} else if err = finalizeOffline(ctx, v, r, log, logPath); err != nil {
			return r, v.Root, errors.Join(captureErr, err)
		}
		return r, v.Root, captureErr
	}, path)
}

func (s *Service) PreserveBackup(parent context.Context, path, kind string, consent bool) (string, error) {
	if !consent {
		return "", errors.New("saved-data owner authorization required")
	}
	if !vault.SupportsBackupKind(kind) {
		return "", errors.New("unsupported backup kind")
	}
	return s.offlineSession(parent, "PRESERVING_BACKUP", func(ctx context.Context) (*model.Report, string, error) {
		return PreserveBackup(ctx, s.config, path, kind, consent)
	})
}
