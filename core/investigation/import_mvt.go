package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/updates"
	"github.com/earendel-dev/guard/core/vault"
)

func analyzeImportedMVT(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, imported acquisition.Import, archive *process.EvidenceArchive, captureError error) error {
	if imported.Format == acquisition.FormatSamsungBackup {
		r.Checks = append(r.Checks, model.Check{ID: "mvt", Status: "NOT_AVAILABLE", Tool: "mvt",
			Reason: "Samsung Smart Switch containers have no reviewed MVT parser. Native scanners can analyze eligible preserved file bytes."})
		return log.Append("analysis", "mvt", "NOT_AVAILABLE")
	}
	if err := checkpointOfflineIntegrity(ctx); err != nil {
		return err
	}
	var err error
	fail := func(e error) error { return e }
	mvtCheck := model.Check{ID: "mvt", Status: "NOT_AVAILABLE", ReasonCode: "MVT_IMPORT_NOT_READY", Reason: "No reviewed isolated MVT runtime and signed IOC source enrolled", Tool: "mvt"}
	var receiptCheck *model.Check
	if imported.IOSDecryptionReceipt {
		receiptCheck = &model.Check{ID: "ios-mvt-decryption-receipt", Status: "NOT_RUN", Tool: "guard-ios-backup",
			Reason: "Verifying an MVT plaintext copy requires a complete capture and the reviewed, isolated MVT adapter."}
	}
	finish := func() error {
		if imported.Format == acquisition.FormatIOSBackup && captureError == nil && c.MVT != nil && c.PythonSandbox != nil &&
			(mvtCheck.Status == "BLOCKED" || mvtCheck.Status == "NOT_AVAILABLE") {
			if err := inspectImportIOSMetadata(ctx, c, r, v, log, imported, archive, receiptCheck); err != nil {
				return err
			}
		}
		r.Checks = append(r.Checks, mvtCheck)
		if receiptCheck != nil {
			r.Checks = append(r.Checks, *receiptCheck)
			if err := log.Append("analysis", receiptCheck.ID, receiptCheck.Status); err != nil {
				return err
			}
		}
		return log.Append("analysis", mvtCheck.ID, mvtCheck.Status)
	}
	if captureError == nil && c.MVT != nil && c.PythonSandbox != nil && archive == nil &&
		(imported.Format == acquisition.FormatIOSBackup || imported.Format == acquisition.FormatIOSFilesystem) {
		view, err := mountSavedIOSInput(ctx, imported, v)
		if err != nil {
			mvtCheck.Status, mvtCheck.ReasonCode, mvtCheck.Reason, mvtCheck.Artifact = "FAILED", "MVT_SAVED_VIEW_UNAVAILABLE", "The read-only view of the saved iOS files could not be opened. The complete saved files remain available.", "mvt.failure.json"
			if err := preserveWorkerFailure(v, mvtCheck.Artifact, err); err != nil {
				return err
			}
			return finish()
		}
		defer view.Close()
		archive = view
	}
	if captureError != nil {
		mvtCheck.Status, mvtCheck.ReasonCode = "NOT_RUN", "IMPORT_CAPTURE_INCOMPLETE"
		mvtCheck.Reason = "Import incomplete; no selected input sampling or fallback"
	} else if c.MVT != nil && c.IOC != nil && c.PythonSandbox != nil {
		loaded, release, e := loadHeldIOC(ctx, c.IOC.Database)
		defer release()
		if e != nil {
			mvtCheck.Status, mvtCheck.ReasonCode = "BLOCKED", "MVT_IOC_REJECTED"
			mvtCheck.Reason = "Signed IOC source rejected before imported-data analysis"
			if errors.Is(e, updates.ErrExpired) {
				mvtCheck.Reason, mvtCheck.ReasonCode = mvtExpiredIOCReason, "EXPIRED"
			}
		} else {
			now := time.Now().UTC()
			health, valid := assessMVTIOCSource(loaded, now)
			if !valid {
				mvtCheck.Status, mvtCheck.ReasonCode, mvtCheck.Reason = "BLOCKED", "MVT_IOC_REJECTED", "Indicator snapshot or signed activation expired or failed verification before MVT started. Original files were retained."
				return finish()
			}
			if err = preserveIOCDatabase(v, loaded.Raw); err != nil {
				return fail(err)
			}
			inputs, hashes := importedMVTInputs(imported)
			snapshotSHA256 := imported.ArchiveSHA256
			scope := "All saved input files; bugreport uses exact original ZIP bytes and metadata; not live acquisition completeness"
			if imported.IOSZIPProjection != nil {
				scope = iosZIPProjectionReason(imported)
			}
			if archive != nil && archive.IsTree() {
				snapshotSHA256 = archive.SHA256()
				scope = "The complete saved logical tree was available through an authenticated read-only view. Module coverage depends on the format and available records."
			}
			projected := imported.Format == acquisition.FormatAndroidQF && archive == nil
			if projected {
				view, selected, selectedHashes, inventory, err := prepareAndroidQFMVTInput(ctx, imported, v)
				if err != nil {
					mvtCheck.Status, mvtCheck.ReasonCode, mvtCheck.Reason, mvtCheck.Artifact = "BLOCKED", "MVT_SAVED_VIEW_UNAVAILABLE", "A verified MVT view could not be constructed. The complete AndroidQF folder remains in the case.", "mvt.failure.json"
					if err := preserveWorkerFailure(v, mvtCheck.Artifact, err); err != nil {
						return err
					}
					return finish()
				}
				defer view.Close()
				archive, inputs, hashes = view, selected, selectedHashes
				snapshotSHA256 = archive.SHA256()
				scope = "Reviewed AndroidQF input files only; the complete selected folder and excluded file list are retained"
				if err := v.Put(androidQFMVTInputArtifact, inventory); err != nil {
					return err
				}
				r.Checks = append(r.Checks, model.Check{ID: "androidqf-mvt-input", Status: "PARTIAL", Tool: "guard-androidqf", Artifact: androidQFMVTInputArtifact,
					ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(inventory)), Reason: fmt.Sprintf("%d files supplied to MVT, %d excluded from MVT and retained in the encrypted case", len(inputs), len(imported.Files)-len(inputs))})
			}
			provenance, err := json.Marshal(map[string]any{"registry": c.IOC.Database, "activation": loaded.Activation, "ioc_health": health, "ioc_review": loaded.Package.ReviewProvenance, "assessed_at": now, "mvt": c.MVT, "python_sha256": c.PythonSHA256, "snapshot_sha256": snapshotSHA256, "original_container": imported.Container, "format": imported.Format, "scope": scope})
			if err != nil {
				return fail(err)
			}
			if err = v.Put("mvt.provenance.json", provenance); err != nil {
				return fail(err)
			}
			freshness := mvtIOCFreshnessCheck(health, provenance, loaded.Package.Source.Updated)
			describeCatalog(&freshness, loaded.Package.ReviewProvenance)
			describeCatalogMatch(&freshness, c.ConfigPath, loaded, now)
			r.Checks = append(r.Checks, freshness)
			run := modules.RunMVTImported
			if imported.Format == acquisition.FormatIntrusionLogs {
				run = modules.RunMVTIntrusionLogs
			}
			if imported.Format == acquisition.FormatIOSBackup {
				run = modules.RunMVTIOSBackup
				if imported.IOSDecryptionReceipt {
					run = modules.RunMVTIOSDecryptedBackup
				}
			}
			if imported.Format == acquisition.FormatIOSFilesystem {
				run = modules.RunMVTIOSFilesystem
			}
			if imported.Format == acquisition.FormatBugreport {
				run = modules.RunMVTBugreport
				original, err := snapshotBugreport(ctx, imported, v)
				if err != nil {
					return err
				}
				defer original.Close()
				archive = original
			}
			result, e := run(ctx, c.Python, c.PythonSHA256, *c.MVT, c.PythonSandbox, loaded.Package.Bundle, inputs, hashes, archive)
			if e != nil {
				mvtCheck.Status, mvtCheck.ReasonCode = "FAILED", "MVT_RUN_FAILED"
				mvtCheck.Reason = "MVT failed or exceeded limits; encrypted diagnostics retained"
				if err = preserveWorkerFailure(v, "mvt.failure.json", e); err != nil {
					return fail(err)
				}
				if receiptCheck != nil {
					receiptCheck.Status, receiptCheck.Artifact = "INCONCLUSIVE", "mvt.failure.json"
					receiptCheck.Reason = "The MVT plaintext copy was not verified and analyzed successfully. The original selected files and limited encrypted diagnostics remain available."
				}
			} else {
				data, e := json.Marshal(result)
				if e != nil {
					return fail(e)
				}
				if err = v.Put("mvt.analysis.json", data); err != nil {
					return fail(err)
				}
				mvtCheck.Status, mvtCheck.ReasonCode = "PARTIAL", ""
				mvtCheck.Reason = fmt.Sprintf("MVT %s received all %d saved files; supported-format analysis does not prove full-device acquisition", result.Version, len(result.Inputs))
				if projected {
					mvtCheck.Reason = fmt.Sprintf("MVT %s received %d selected AndroidQF files. The signed input record lists all excluded originals.", result.Version, len(result.Inputs))
				}
				if imported.Format == acquisition.FormatIOSFilesystem {
					mvtCheck.Reason = fmt.Sprintf("MVT %s ran check-fs on the saved iOS filesystem tree. %d preserved files were available to its modules. The complete engine outputs and diagnostics are retained.", result.Version, len(result.Inputs))
					if imported.IOSZIPProjection != nil {
						mvtCheck.Reason = fmt.Sprintf("MVT %s ran check-fs on %d reviewed entries in the preserved ZIP. Other archive entries were outside this check.", result.Version, len(result.Inputs))
					}
				}
				mvtCheck.Artifact = "mvt.analysis.json"
				mvtCheck.ArtifactSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
				if summary := result.AndroidQF; summary != nil {
					r.Checks = append(r.Checks, model.Check{ID: "androidqf-parser-coverage", Status: "PARTIAL", Tool: "guard-androidqf-accounting", Artifact: "mvt.analysis.json", Reason: fmt.Sprintf("%d metadata records compared with actual MVT outputs across %d input files. %d files have no independently verified parser coverage. See per-file unsupported-row counts; this is not complete acquisition or full-device analysis.", summary.VerifiedRecords, len(summary.Files), summary.UnverifiedFiles)})
					if err := recordAndroidQFLogTimes(r, v, log, imported, result, mvtCheck.ArtifactSHA256); err != nil {
						return fail(err)
					}
				}
				if summary := result.Intrusion; summary != nil && imported.Format == acquisition.FormatIntrusionLogs {
					known, unknown, unprocessed := 0, 0, 0
					for kind, n := range summary.UniqueEvents {
						if kind == "dns_event" || kind == "connect_event" || kind == "security_event" {
							known += n
						} else {
							unknown += n
						}
					}
					for _, file := range summary.Files {
						if file.Status == "UNPROCESSED" {
							unprocessed++
						}
					}
					r.Checks = append(r.Checks, model.Check{ID: "intrusion-log-coverage", Status: "PARTIAL", Tool: "guard-intrusion-import", Artifact: "mvt.analysis.json", Reason: fmt.Sprintf("%d source events; %d duplicate payloads; %d supported unique events parsed by MVT; %d unknown unique events and %d non-text files unassessed. Source timestamps are not independently authenticated", summary.Events, summary.Duplicates, known, unknown, unprocessed)})
					if err = preserveIntrusionTimeline(ctx, r, v, log, imported, summary.NetworkTimeline, mvtCheck.ArtifactSHA256); err != nil {
						return fail(err)
					}
				}
				if backup := result.Backup; imported.Format == acquisition.FormatIOSBackup && backup != nil {
					if !result.Executed {
						mvtCheck.Status, mvtCheck.ReasonCode, mvtCheck.Reason = "NOT_RUN", "IOS_BACKUP_ENCRYPTED", encryptedIOSBackupReason
					}
					if err = recordImportIOSMetadata(r, v, log, imported, backup, receiptCheck, result.Executed); err != nil {
						return fail(err)
					}
					if err = recordIOSMVTManifestCoverage(r, v, log, imported, result, mvtCheck.ArtifactSHA256); err != nil {
						return fail(err)
					}
					if result.Executed {
						comparison := reconcileIOSSafariOriginals(imported, result)
						if err = recordIOSSafariComparison(r, v, log, comparison, mvtCheck.ArtifactSHA256); err != nil {
							return fail(err)
						}
						if err = recordIOSWebTimeline(r, v, log, imported, result, comparison); err != nil {
							return fail(err)
						}
					}
					if err = recordIOSMVTBrowserCoverage(r, v, log, imported, result, mvtCheck.ArtifactSHA256); err != nil {
						return fail(err)
					}
				}
				var sources map[string]mvtFindingSource
				if imported.Format == acquisition.FormatIOSBackup || imported.Format == acquisition.FormatIOSFilesystem {
					sources, err = recordIOSMVTFindingSources(r, v, log, imported, result)
					if err != nil {
						return fail(err)
					}
				}
				findings := result.Findings
				if projected {
					findings = append([]model.Finding(nil), findings...)
					for i := range findings {
						if findings[i].Artifact == imported.InventoryArtifact() {
							findings[i].Artifact = androidQFMVTInputArtifact
						}
					}
				}
				if imported.Format == acquisition.FormatIntrusionLogs {
					findings, sources, err = reviewMVTIntrusionFindings(ctx, r, v, log, imported, result, mvtCheck.ArtifactSHA256)
					if err != nil {
						return fail(err)
					}
				} else if imported.Format == acquisition.FormatIOSBackup || imported.Format == acquisition.FormatIOSFilesystem {
					findings, err = recordIOSMVTDomainReview(r, v, log, result, sources, mvtCheck.ArtifactSHA256)
					if err != nil {
						return fail(err)
					}
				}
				appendAssessedFindingsWithSources(r, findings, indicatorAssessment("MVT "+result.Version, mvtCheck.Artifact, "mvt.provenance.json", loaded.Package.Source, false), sources)
				if imported.IOSUnlocked {
					r.Limitations = append(r.Limitations, "MVT used the readable files produced by Guard from the preserved encrypted original. Backup coverage depends on the files and modules available.")
				}
				for _, limitation := range result.Limitations {
					if imported.IOSUnlocked && strings.HasPrefix(limitation, "Owner-supplied plaintext MVT copy.") {
						continue
					}
					r.Limitations = append(r.Limitations, limitation)
				}
			}
		}
	}
	return finish()
}

func importedMVTInputs(imported acquisition.Import) (map[string]string, map[string]string) {
	inputs, hashes := make(map[string]string, len(imported.Files)), make(map[string]string, len(imported.Files))
	for _, file := range imported.Files {
		inputs[file.Path], hashes[file.Path] = file.Artifact, file.SHA256
	}
	return inputs, hashes
}

func preserveIntrusionTimeline(ctx context.Context, r *model.Report, v *vault.Vault, log *audit.Log, imported acquisition.Import, timeline *modules.IntrusionNetworkTimeline, mvtSHA256 string) error {
	check := model.Check{ID: intrusionTimelineCheck, Status: "NOT_AVAILABLE", Reason: "The enrolled adapter did not produce timeline coverage", Tool: "guard-intrusion-timeline/1"}
	if timeline != nil {
		if err := verifyIntrusionTimelineLines(ctx, v, timeline); err != nil {
			if !errors.Is(err, errIntrusionTimelineSource) {
				return err
			}
			check.Status, check.Artifact, check.ArtifactSHA256 = "INCONCLUSIVE", "mvt.analysis.json", mvtSHA256
			check.ReasonCode = "ORIGINAL_LINE_MISMATCH"
			check.Reason = "At least one timeline candidate disagrees with the original log lines. The case retains the original engine output."
			r.Checks = append(r.Checks, check)
			return log.Append("analysis", check.ID, check.Status)
		}
		refs := make(map[string]string)
		for _, link := range timeline.Links {
			refs[link.DNS.Artifact], refs[link.Connection.Artifact] = "", ""
		}
		for _, file := range imported.Files {
			if _, used := refs[file.Artifact]; used {
				refs[file.Artifact] = file.SHA256
			}
		}
		record, err := json.Marshal(intrusionTimelineRecord{Schema: 1, SourceHash: refs, Timeline: timeline})
		if err != nil {
			return err
		}
		check.Status, check.Artifact = "PARTIAL", intrusionTimelineArtifact
		check.ArtifactSHA256 = fmt.Sprintf("%x", sha256.Sum256(record))
		check.Reason = fmt.Sprintf("%d unique earlier DNS candidates for connections, %d ambiguous, %d unmatched, %d with unusable fields, %d links beyond the result limit. Candidate links use the reported package, IP and source clock. Attribution and connection success require independent evidence.",
			timeline.Matched, timeline.ConnectionAmbiguous, timeline.ConnectionUnmatched, timeline.ConnectionUnusable, timeline.LinksOmitted)
		if err = v.Put(check.Artifact, record); err != nil {
			return err
		}
	}
	r.Checks = append(r.Checks, check)
	return log.Append("analysis", check.ID, check.Status)
}
