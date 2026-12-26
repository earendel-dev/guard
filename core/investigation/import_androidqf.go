package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/buildinfo"
	"github.com/earendel-dev/guard/core/host"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

// ImportAndroidQF imports all files from an existing capture. It never invokes acquisition tools.
func ImportAndroidQF(ctx context.Context, c Config, directory string, consent bool) (*model.Report, string, error) {
	return importSavedCapture(ctx, c, directory, consent, acquisition.FormatAndroidQF, false)
}

// ImportIntrusionLogs analyzes owner-saved logs; it never enables logging on a device.
func ImportIntrusionLogs(ctx context.Context, c Config, source string, consent bool) (*model.Report, string, error) {
	return importSavedCapture(ctx, c, source, consent, acquisition.FormatIntrusionLogs, false)
}

// ImportIOSBackup preserves a complete bounded saved backup; no pairing or device operation exists.
func ImportIOSBackup(ctx context.Context, c Config, directory string, consent bool) (*model.Report, string, error) {
	return importSavedCapture(ctx, c, directory, consent, acquisition.FormatIOSBackup, false)
}

// ImportIOSFilesystem analyzes a saved file tree without contacting a device.
func ImportIOSFilesystem(ctx context.Context, c Config, source string, consent bool) (*model.Report, string, error) {
	return importSavedCapture(ctx, c, source, consent, acquisition.FormatIOSFilesystem, false)
}

// ImportIOSDecryptedBackup accepts an owner-supplied MVT plaintext copy with its hash receipt.
func ImportIOSDecryptedBackup(ctx context.Context, c Config, path string, consent bool) (*model.Report, string, error) {
	return importSavedCapture(ctx, c, path, consent, acquisition.FormatIOSBackup, true)
}

func ImportSamsungBackup(ctx context.Context, c Config, source string, consent bool) (*model.Report, string, error) {
	return importSavedCapture(ctx, c, source, consent, acquisition.FormatSamsungBackup, false)
}

// ImportBugreport accepts a saved ZIP only; it never requests a fresh phone dump.
func ImportBugreport(ctx context.Context, c Config, source string, consent bool) (*model.Report, string, error) {
	if !consent {
		return nil, "", errors.New("explicit saved-bugreport owner authorization required")
	}
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() {
		return nil, "", errors.New("saved bugreport must be an ordinary ZIP file")
	}
	return importSavedCapture(ctx, c, source, consent, acquisition.FormatBugreport, false)
}

func importSavedCapture(ctx context.Context, c Config, directory string, consent bool, format string, decryptionReceipt bool) (*model.Report, string, error) {
	return importSavedCaptureWithUnlock(ctx, c, directory, consent, format, decryptionReceipt, nil)
}

func importSavedCaptureWithUnlock(ctx context.Context, c Config, directory string, consent bool, format string, decryptionReceipt bool, password []byte) (*model.Report, string, error) {
	if !consent {
		return nil, "", errors.New("explicit authorization to analyze saved data required")
	}
	mode := "IMPORTING_ANDROIDQF"
	if format == acquisition.FormatIOSBackup {
		mode = "IMPORTING_IOS_BACKUP"
	} else if format == acquisition.FormatIOSFilesystem {
		mode = "IMPORTING_IOS_FILESYSTEM"
	} else if format == acquisition.FormatBugreport {
		mode = "IMPORTING_BUGREPORT"
	} else if format == acquisition.FormatIntrusionLogs {
		mode = "IMPORTING_INTRUSION_LOGS"
	} else if format == acquisition.FormatSamsungBackup {
		mode = "IMPORTING_SAMSUNG_BACKUP"
	}
	return runGuardedOffline(ctx, c, mode, func(ctx context.Context) (*model.Report, string, error) {
		return importSavedCaptureUnchecked(ctx, c, directory, consent, format, decryptionReceipt, password)
	}, directory)
}

func importSavedCaptureUnchecked(ctx context.Context, c Config, directory string, consent bool, format string, decryptionReceipt bool, password []byte) (result *model.Report, resultPath string, resultError error) {
	if !consent {
		return nil, "", errors.New("explicit authorization to analyze the original device owner's saved data required")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return nil, "", errors.New("sealed saved-data import currently requires Linux amd64; use the Linux/WSL environment")
	}
	seen := map[string]bool{}
	for _, engine := range c.NativeEngines {
		if (engine.Kind != "yara" && engine.Kind != "clamav" && engine.Kind != "yara-x") || seen[engine.Kind] {
			return nil, "", errors.New("invalid native enrollment")
		}
		seen[engine.Kind] = true
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	started := time.Now().UTC()
	source, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return nil, "", err
	}
	source, err = filepath.Abs(source)
	if err != nil {
		return nil, "", err
	}
	for _, destination := range []*string{&c.EvidenceRoot, &c.KeyRoot} {
		resolved, e := resolveDestination(*destination)
		if e != nil {
			return nil, "", e
		}
		rel, e := filepath.Rel(source, resolved)
		if e == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return nil, "", errors.New("import output and keys must be outside the immutable source directory")
		}
		*destination = resolved
	}
	v, err := vault.New(c.EvidenceRoot, c.KeyRoot)
	if err != nil {
		return nil, "", err
	}
	fail := func(e error) (*model.Report, string, error) { return nil, v.Root, e }
	logPath := filepath.Join(v.Root, "audit.pending")
	log, err := v.NewAuditLog()
	if err != nil {
		return fail(err)
	}
	defer log.Close()
	defer func() { finalizeOfflineTamper(ctx, v, log, logPath, &result, &resultPath, &resultError) }()
	kind, sourceLabel := "androidqf-import", "saved AndroidQF directory or ZIP"
	if format == acquisition.FormatIOSBackup {
		kind, sourceLabel = "ios-backup-import", "saved iPhone/iPad backup directory or ZIP"
		if decryptionReceipt {
			sourceLabel = "owner-supplied MVT plaintext iPhone/iPad backup copy"
		}
	} else if format == acquisition.FormatIOSFilesystem {
		kind, sourceLabel = "ios-filesystem-import", "saved iPhone/iPad filesystem export"
	} else if format == acquisition.FormatBugreport {
		kind, sourceLabel = "bugreport-import", "saved Android bugreport ZIP; original device wall-clock metadata retained"
	} else if format == acquisition.FormatIntrusionLogs {
		kind, sourceLabel = "intrusion-logs-import", "saved Android Intrusion Logs; no device logging enabled or acquired"
	} else if format == acquisition.FormatSamsungBackup {
		kind, sourceLabel = "samsung-backup-import", "owner-selected Samsung backup files"
	}
	if err = log.Append(kind, v.ID, "STARTED"); err != nil {
		return fail(err)
	}
	saved := &model.SavedInput{Format: format, OwnerConsent: consent}
	r := &model.Report{Schema: 1, Version: buildinfo.Version, CaseID: v.ID, Started: started, Device: map[string]string{"source": sourceLabel}, Host: host.Assess(ctx), Findings: []model.Finding{},
		Acquisition: &model.Acquisition{Method: "SAVED_CAPTURE_IMPORT", SideEffects: "Import reads the selected host-side input without issuing device commands.", Saved: saved}, Checks: []model.Check{
			{ID: "live-acquisition", Status: "NOT_RUN", Reason: "Existing owner-authorized capture imported offline; no phone commands issued", Tool: "guard-import"},
			{ID: "host-attestation", Status: "INCONCLUSIVE", Reason: "In-OS observations are not an independent trust anchor", Tool: "guard-host"},
		}, Limitations: []string{"All files within the accepted saved source are preserved; import integrity does not establish original acquisition completeness or source publisher authenticity.", "Original acquisition side effects are outside this import workflow. Missing device partitions and unsupported formats remain unassessed."}}
	live, isLive := ctx.Value(androidQFLiveCaptureKey{}).(androidQFLiveCapture)
	if isLive && format == acquisition.FormatAndroidQF {
		r.Device["source"] = "Direct AndroidQF " + process.AndroidQFVersion
		r.Device["serial"] = live.Serial
		r.Acquisition.Method = "ANDROIDQF_LIVE_PROPERTIES"
		if len(live.Modules) > 1 {
			r.Acquisition.Method = "ANDROIDQF_LIVE_METADATA"
		}
		r.Acquisition.ReadOnlyConsent = true
		r.Acquisition.SideEffects = "AndroidQF used brokered USB reads. The device may log the commands."
		provenance, err := json.Marshal(map[string]any{
			"version": process.AndroidQFVersion, "binary_sha256": process.AndroidQFSHA256,
			"modules": live.Modules, "adb_sha256": c.ADBSHA256, "transport_serial": live.Serial, "stopped": live.Stopped,
		})
		if err != nil {
			return fail(err)
		}
		if err := v.Put("androidqf.live.json", provenance); err != nil {
			return fail(err)
		}
		completed := 0
		for _, module := range live.Modules {
			if module.Status == "COMPLETED" {
				completed++
			}
		}
		r.Checks[0] = model.Check{ID: "androidqf-live-coverage", Status: "PARTIAL", Tool: "AndroidQF " + process.AndroidQFVersion,
			Reason:   fmt.Sprintf("%d of %d requested read-only AndroidQF modules completed. This profile collects limited metadata, not a full device image.", completed, len(live.Modules)),
			Artifact: "androidqf.live.json", ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(provenance))}
		for _, module := range live.Modules {
			var pathCoverage *model.AndroidQFPathCoverage
			var packageCoverage *model.AndroidQFPackageCoverage
			reason := map[string]string{
				"COMPLETED": "All files expected from the module were captured.",
				"PARTIAL":   "The module produced only part of the expected output. Available files were retained for import.",
				"FAILED":    "The module produced no usable capture.",
				"CANCELLED": "Collection was cancelled while the module was active.",
				"NOT_RUN":   "Collection was cancelled before this module started.",
			}[module.Status]
			if module.Module == process.AndroidQFProcesses && module.Status == "COMPLETED" {
				reason = "The process list contains the user, process ID, parent process ID and name returned by the reviewed read."
			}
			if module.Module == process.AndroidQFRoot && module.Status == "COMPLETED" {
				reason = "AndroidQF looked for the reviewed binary names in the shell PATH and preserved the returned paths."
			}
			if module.Module == process.AndroidQFEnvironment && module.Status == "COMPLETED" {
				reason = "AndroidQF preserved the environment reported by the phone's USB debugging shell."
			}
			if module.Module == process.AndroidQFFiles && module.FileScope != nil && (module.Status == "PARTIAL" || module.Status == "COMPLETED") {
				s := module.FileScope
				pathCoverage = &model.AndroidQFPathCoverage{Paths: s.Paths, Listed: len(s.AvailableRoots), Empty: len(s.EmptyRoots),
					Absent: len(s.AbsentRoots), Partial: len(s.PartialRoots), Unavailable: len(s.UnavailableRoots)}
				reason = fmt.Sprintf("AndroidQF recorded %d paths. Folders with a complete list: %d. Empty: %d. Absent: %d. Partial: %d. Unavailable: %d. This check covers paths in system and USB debugging folders.",
					s.Paths, len(s.AvailableRoots), len(s.EmptyRoots), len(s.AbsentRoots), len(s.PartialRoots), len(s.UnavailableRoots))
			}
			if module.Module == process.AndroidQFPackages {
				if gap := module.PackageGaps; gap != nil && (module.Status == "PARTIAL" || module.Status == "COMPLETED") {
					packageCoverage = &model.AndroidQFPackageCoverage{MissingPaths: gap.MissingPaths, MissingClassification: gap.MissingClassification,
						OutsideInstalled: gap.OutsideInstalled, Fallback: gap.Fallback, OwnerOnly: gap.OwnerOnly}
				}
				switch module.Status {
				case "COMPLETED":
					reason = "AndroidQF saved the package inventory and reported APK paths. APK files were not collected by this module."
					if gap := module.PackageGaps; gap != nil && gap.OutsideInstalled > 0 {
						reason += fmt.Sprintf(" %d inventory entries outside the installed-app lists had no APK path.", gap.OutsideInstalled)
					}
				case "PARTIAL":
					reason = "AndroidQF saved an inventory with some unavailable installer, path or classification data. APK files were not collected by this module."
					if gap := module.PackageGaps; gap != nil {
						reason = fmt.Sprintf("AndroidQF saved the available inventory. %d path queries and %d classification queries returned incomplete data.",
							gap.MissingPaths, gap.MissingClassification)
						if gap.Fallback {
							reason += " AndroidQF used an alternative list whose installer details are unavailable."
						}
					}
				}
			}
			code := ""
			switch module.Issue {
			case "TRANSPORT_LIMIT":
				reason += " A transport output limit was reached."
			case "READ_TIMEOUT":
				reason += " The selected read exceeded its deadline."
			case "DUMP_DIAGNOSTICS":
				code = "ANDROIDQF_DUMP_DIAGNOSTICS"
				reason += " Device diagnostics were retained separately. Some services may be missing."
			case "OWNER_ONLY":
				reason += " AndroidQF used the verified user 0 list. The original multi-user UID listing was retained separately."
			}
			r.Checks = append(r.Checks, model.Check{ID: "androidqf-live-" + string(module.Module), Status: module.Status, Reason: reason, ReasonCode: code,
				AndroidQFPaths: pathCoverage, AndroidQFPackages: packageCoverage,
				Tool: r.Checks[0].Tool, Artifact: r.Checks[0].Artifact, ArtifactSHA256: r.Checks[0].ArtifactSHA256})
		}
		r.Limitations = []string{"Analysis coverage depends on the selected modules and the metadata returned by the device."}
	}
	if scope := offlineScope(ctx); scope != nil {
		scope.report = r
	}
	defer func() { finalizeOfflineCancellation(ctx, v, r, log, logPath, &result, &resultPath, &resultError) }()
	if err = checkpointOfflineIntegrity(ctx); err != nil {
		return fail(err)
	}
	captureStarted := time.Now().UTC()
	capture := acquisition.CaptureAndroidQF
	if format == acquisition.FormatAndroidQF {
		capture = acquisition.CaptureExpandedAndroidQF
	} else if format == acquisition.FormatIOSBackup {
		capture = acquisition.CaptureIOSBackup
	} else if format == acquisition.FormatIOSFilesystem {
		capture = acquisition.CaptureIOSFilesystem
	} else if format == acquisition.FormatSamsungBackup {
		capture = acquisition.CaptureSamsungBackup
	}
	imported, archive, captureError := capture(ctx, source, v)
	captureFinished := time.Now().UTC()
	imported.Format = format
	imported.IOSDecryptionReceipt = decryptionReceipt
	if archive != nil {
		defer archive.Close()
	}
	data, err := json.Marshal(imported)
	if err != nil {
		return fail(err)
	}
	saved.Inventory = imported.InventoryArtifact()
	unlock := len(password) != 0 && captureError == nil
	if unlock {
		saved.Inventory = encryptedIOSInventory
	}
	if err = v.Put(saved.Inventory, data); err != nil {
		return fail(err)
	}
	saved.PreservedBytes = imported.TotalBytes
	saved.Complete = captureError == nil && imported.Complete
	for _, file := range imported.Files {
		if file.Status == "PRESERVED" {
			saved.PreservedFiles++
		}
	}
	if container := imported.Container; container != nil && container.Complete {
		saved.ArchiveBytes, saved.OriginalSHA256 = &container.Size, container.SHA256
	}
	reason := fmt.Sprintf("All %d files (%d bytes) preserved and source hashes rechecked", saved.PreservedFiles, saved.PreservedBytes)
	if archive != nil {
		reason += "; anonymous snapshot sealed"
	}
	check := model.Check{ID: kind, Status: "COMPLETED", Reason: reason, Tool: "guard-import", Artifact: saved.Inventory, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Started: &captureStarted, Finished: &captureFinished}
	if scope := imported.IOSZIPProjection; scope != nil {
		saved.ArchiveEntries = &scope.Entries
		saved.ArchiveScope = savedIOSArchiveScope(imported)
		saved.Complete = false
		check.Status, check.Reason = "PARTIAL", iosZIPProjectionReason(imported)
	}
	if captureError != nil {
		check.Status, check.ReasonCode = "FAILED", "IMPORT_CAPTURE_INCOMPLETE"
		check.Reason = "Import did not complete. Any captured bytes are retained. Analysis did not start."
		var shortfall *acquisition.StorageShortfall
		if errors.As(captureError, &shortfall) {
			check.Status, check.ReasonCode = "BLOCKED", "IMPORT_STORAGE_SHORTFALL"
			check.Reason = shortfall.Error() + ". Captured bytes were retained."
			check.Storage = &model.StorageSpace{RequiredBytes: shortfall.RequiredBytes, AvailableBytes: shortfall.AvailableBytes}
		}
		if container := imported.Container; container != nil && container.Complete {
			check.Status = "PARTIAL"
			if shortfall == nil {
				check.ReasonCode = "IMPORT_ARCHIVE_ONLY"
				check.Reason = "The original ZIP was preserved in full. Member import did not complete. Analysis did not start."
			}
		} else if saved.PreservedFiles > 0 && (errors.Is(captureError, context.Canceled) || errors.Is(captureError, context.DeadlineExceeded)) {
			check.Status = "PARTIAL"
		}
	}
	r.Checks = append(r.Checks, check)
	if err = log.Append(kind, v.ID, check.Status); err != nil {
		return fail(err)
	}
	if err = ctx.Err(); err != nil {
		return fail(errors.Join(captureError, err))
	}
	if unlock {
		latest, check := unlockSavedIOS(ctx, c, v, imported, password)
		clear(password)
		analysisInventory := data
		if latest.Complete {
			imported, archive = latest, nil
			analysisInventory, err = json.Marshal(imported)
			if err != nil {
				return fail(err)
			}
			check.Artifact, check.ArtifactSHA256 = imported.InventoryArtifact(), fmt.Sprintf("%x", sha256.Sum256(analysisInventory))
		}
		if err = v.Put(imported.InventoryArtifact(), analysisInventory); err != nil {
			return fail(err)
		}
		r.Checks = append(r.Checks, check)
		if err = log.Append("analysis", check.ID, check.Status); err != nil {
			return fail(err)
		}
		if err = ctx.Err(); err != nil {
			return fail(err)
		}
	}
	if format == acquisition.FormatAndroidQF {
		if err = appendImportSourceChecks(r, v, imported); err != nil {
			return fail(err)
		}
	}
	if live.Stopped {
		r.Checks = append(r.Checks, model.Check{ID: "analysis-after-cancellation", Tool: "guard-import",
			Status: "NOT_RUN", Reason: "Collection was cancelled. Completed exports were preserved. Engine analysis did not start."})
		if err = log.Append("analysis", "analysis-after-cancellation", "NOT_RUN"); err != nil {
			return fail(err)
		}
	} else {
		if format == acquisition.FormatAndroidQF && captureError == nil {
			acquisition.NotifyAndroidQFProgress(ctx, "ANALYSIS_ANDROIDQF_MVT", 0, 0)
		}
		if err = analyzeImportedMVT(ctx, c, r, v, log, imported, archive, captureError); err != nil {
			return fail(err)
		}
		if format == acquisition.FormatAndroidQF && captureError == nil {
			acquisition.NotifyAndroidQFProgress(ctx, "ANALYSIS_ANDROIDQF_FILES", 0, 0)
		}
		if err = analyzeImportedNative(ctx, c, r, v, log, imported); err != nil {
			return fail(err)
		}
	}
	for _, id := range []string{"ios-live-acquisition", "ios-backup-decryption", "firmware", "baseband", "runtime-os-telemetry"} {
		if unlock && id == "ios-backup-decryption" {
			continue
		}
		r.Checks = append(r.Checks, model.Check{ID: id, Status: "NOT_AVAILABLE", Reason: "Not executed in this import workflow", Tool: id})
	}
	if err = ctx.Err(); err != nil {
		return fail(err)
	}
	if err = finalizeOffline(ctx, v, r, log, logPath); err != nil {
		return fail(err)
	}
	return r, v.Root, captureError
}
