package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/storage"
	"github.com/earendel-dev/guard/core/vault"
)

type importedScan struct {
	MemberInputs    int                         `json:"member_inputs,omitempty"`
	MemberCompleted int                         `json:"member_completed,omitempty"`
	Members         *acquisition.APKMemberCheck `json:"apk_member_check,omitempty"`
	Artifact        string                      `json:"artifact"`
	ArtifactSHA256  string                      `json:"artifact_sha256"`
	Status          string                      `json:"status"`
	Result          string                      `json:"result,omitempty"`
	ResultSHA256    string                      `json:"result_sha256,omitempty"`
	PayloadSHA256   string                      `json:"payload_sha256,omitempty"`
	Reason          string                      `json:"reason,omitempty"`
	ReasonCode      string                      `json:"reason_code,omitempty"`
}

func (row *importedScan) recordOutcome(result engines.ArtifactScan, batchReason, kind string) {
	row.MemberInputs, row.MemberCompleted = 0, 0
	row.Status, row.Reason, row.ReasonCode, row.Members = result.Status, batchReason, "", nil
	if result.Status == "COMPLETED" {
		row.Reason = "The scanner completed this file within its profile."
	}
	if result.Status != "PARTIAL" || kind != "clamav" {
		return
	}
	if result.BytecodeTimeout && result.ArchiveCoverage != nil {
		row.Members = result.ArchiveCoverage.Members
		if scan := result.ArchiveCoverage.MemberScan; scan != nil {
			row.MemberInputs, row.MemberCompleted = scan.Nonempty, scan.Completed
		}
	}
	// Only interpret the engine's own per-file markers. A batch's reason
	// cannot establish which file reached a limit.
	limited := slices.ContainsFunc(result.Matches, func(m string) bool {
		return strings.HasPrefix(m, "Heuristics.Limits.")
	})
	switch {
	case limited && result.BytecodeTimeout:
		row.ReasonCode = "CLAMAV_MULTIPLE_LIMITS"
		row.Reason = "A ClamAV signature timed out and the scanner reported a file limit. Coverage is incomplete."
	case result.BytecodeTimeout:
		row.ReasonCode = "CLAMAV_BYTECODE_TIMEOUT"
		row.Reason = "A ClamAV signature exceeded its time allowance. Other available results were kept."
	case slices.Contains(result.Matches, "Heuristics.Limits.Exceeded.MaxScanTime"):
		row.ReasonCode = "CLAMAV_SCAN_TIMEOUT"
		row.Reason = "ClamAV reached the time limit for this file. Coverage is incomplete."
	case limited:
		row.ReasonCode = "CLAMAV_SCAN_LIMIT"
		row.Reason = "ClamAV reached a scanning limit for this file. Coverage is incomplete."
	}
}

// Independent ZIP checks never count as completed malware scans.
func recordMemberChecks(check *model.Check, rows []importedScan) {
	if check.Tool != "clamav" || check.Scanner == nil {
		return
	}
	var checked, complete, verified int
	for _, row := range rows {
		m := row.Members
		if row.Status != "PARTIAL" || m == nil {
			continue
		}
		checked++
		verified += m.Verified
		if row.MemberInputs > 0 && row.MemberInputs <= m.Verified && row.MemberCompleted >= 0 && row.MemberCompleted <= row.MemberInputs {
			check.Scanner.MemberInputs += row.MemberInputs
			check.Scanner.MemberCompleted += row.MemberCompleted
		}
		if m.Entries > 0 && m.Verified == m.Entries && m.Reason == "" {
			complete++
		}
	}
	if checked == 0 {
		return
	}
	check.Scanner.ArchivesChecked = checked
	check.Scanner.ArchivesConsistent = complete
	check.Scanner.VerifiedMembers = verified
	check.Reason += fmt.Sprintf(" Independent ZIP header, size and CRC checks passed for all listed entries in %d of %d APKs with ClamAV timeouts. %d entries verified. Scanner coverage remains partial.", complete, checked, verified)
	if check.Scanner.MemberInputs > 0 {
		check.Reason += fmt.Sprintf(" ClamAV separately completed %d of %d nonempty expanded members. This does not establish full container coverage.", check.Scanner.MemberCompleted, check.Scanner.MemberInputs)
	}
}

// Record the policy of the session that actually produced file outcomes.
// Older reports and checks without a scanner result have no timing field.
func recordClamAVTiming(ctx context.Context, check *model.Check, hasOutcome bool) {
	if !hasOutcome || check.Tool != "clamav" {
		return
	}
	check.ClamAVTiming = "STANDARD"
	if process.LongClamAV(ctx) {
		check.ClamAVTiming = "EXTENDED"
	}
}

// analyzeImportedNative scans bounded groups of verified bytes from the encrypted vault.
func analyzeImportedNative(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, imported acquisition.Import) error {
	if err := checkpointOfflineIntegrity(ctx); err != nil {
		return err
	}
	if imported.Format == acquisition.FormatAndroidQF && imported.Complete && imported.SourceIntegrity != "FAILED" && canCheckReferences(ctx, c) {
		if err := checkAndroidQFReferences(ctx, c, r, v, log, imported.Files); err != nil {
			return err
		}
	}
	largeCheckPrefix, largeArtifactPrefix := "import-large", "native.large"
	if imported.Format == acquisition.FormatDiskImageFiles {
		largeCheckPrefix, largeArtifactPrefix = "disk-image-files-large", "disk-files.large"
	}
	if imported.Complete && imported.SourceIntegrity != "FAILED" {
		var inputs []apkSignatureInput
		for _, file := range imported.Files {
			if file.Status == "PRESERVED" && len(file.Chunks) > 0 {
				inputs = append(inputs, apkSignatureInput{name: file.Artifact, size: file.Size, hash: file.SHA256,
					large: &largeAPKPayload{Chunks: file.Chunks, TransportBytes: file.Size, ReceiptSHA256: file.ReceiptSHA256}})
			}
		}
		if err := analyzeLargeNative(ctx, c, r, v, log, inputs, largeCheckPrefix, "large saved file", nil, nil); err != nil {
			return err
		}
	}
	prefix := "androidqf"
	if imported.Format == acquisition.FormatIOSBackup {
		prefix = "ios"
	} else if imported.Format == acquisition.FormatIOSFilesystem {
		prefix = "ios-filesystem"
	} else if imported.Format == acquisition.FormatBugreport {
		prefix = "bugreport"
	} else if imported.Format == acquisition.FormatIntrusionLogs {
		prefix = "intrusion"
	} else if imported.Format == acquisition.FormatSamsungBackup {
		prefix = "samsung"
	} else if imported.Format == acquisition.FormatDiskImageFiles {
		prefix = "disk-image-files"
	}
	for _, kind := range []string{"yara", "clamav", "yara-x"} {
		check := model.Check{ID: kind, Status: "NOT_AVAILABLE", Reason: "No reviewed native engine/database enrolled for imported files", Tool: kind}
		if imported.Format == acquisition.FormatDiskImageFiles {
			check.ID = prefix + "-" + kind
		}
		var config *engines.CapturedConfig
		for i := range c.NativeEngines {
			if c.NativeEngines[i].Kind == kind {
				config = &c.NativeEngines[i]
			}
		}
		if config != nil {
			check.Status = "BLOCKED"
			check.Reason = "Native import analysis requires Linux OS isolation and a complete source capture"
			if imported.Complete && imported.SourceIntegrity != "FAILED" && c.PythonSandbox != nil {
				check.Status = "COMPLETED"
				check.Reason = "Every preserved input file scanned; no full-device coverage claim"
				if imported.IOSZIPProjection != nil {
					check.Status = "PARTIAL"
					check.Reason = "Only the reviewed entries from the large iOS ZIP were sent to this scanner"
				}
				rows, err := scanImportedNativeFiles(ctx, c, r, v, *config, imported.Files, largeArtifactPrefix)
				if err != nil {
					return err
				}
				counts := make(map[string]int)
				for _, row := range rows {
					counts[row.Status]++
					if row.Status != "COMPLETED" {
						check.Status = "PARTIAL"
						check.Reason = "Some imported files were not completely analyzed; inspect full per-file inventory"
					}
				}
				recordClamAVTiming(ctx, &check, counts["COMPLETED"]+counts["PARTIAL"] > 0)
				if imported.IOSZIPProjection == nil {
					check.Scanner = &model.ScannerCoverage{
						Eligible: len(rows), Completed: counts["COMPLETED"], Limited: counts["PARTIAL"],
						Unprocessed: len(rows) - counts["COMPLETED"] - counts["PARTIAL"],
					}
				}
				recordMemberChecks(&check, rows)
				data, err := json.Marshal(rows)
				if err != nil {
					return err
				}
				check.Artifact = prefix + "." + kind + ".json"
				if err = v.Put(check.Artifact, data); err != nil {
					return err
				}
				check.ArtifactSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
			}
		}
		r.Checks = append(r.Checks, check)
		if err := log.Append("analysis", check.ID, check.Status); err != nil {
			return err
		}
	}
	isAndroidQF := imported.InventoryArtifact() == "androidqf.import.json"
	if isAndroidQF || imported.Format == acquisition.FormatSamsungBackup || imported.Format == acquisition.FormatDiskImageFiles {
		signatureCheck := prefix + "-apk-signatures"
		if !imported.Complete || imported.SourceIntegrity == "FAILED" {
			r.Checks = append(r.Checks, model.Check{ID: signatureCheck, Status: "NOT_RUN", Reason: "Capture was incomplete or failed source integrity checks", Tool: "guard-apk-signatures/1"})
			if err := log.Append("analysis", signatureCheck, "NOT_RUN"); err != nil {
				return err
			}
		} else if err := analyzeAPKSignatures(ctx, c, r, v, log, signatureCheck, importedAPKSignatureInputs(imported), true); err != nil {
			return err
		}
		if err := analyzeImportedDEX(ctx, c, r, v, log, imported, prefix); err != nil {
			return err
		}
		if isAndroidQF {
			return correlateAndroidQFSigners(ctx, r, v, log)
		}
	}
	return nil
}

func scanImportedNativeFiles(ctx context.Context, c Config, r *model.Report, v *vault.Vault, config engines.CapturedConfig, files []acquisition.ImportedFile, largeArtifactPrefix string) ([]importedScan, error) {
	whole := map[string]importedScan{}
	if slices.ContainsFunc(files, func(file acquisition.ImportedFile) bool { return len(file.Chunks) > 0 }) {
		data, err := v.ReadVerified(largeArtifactPrefix + "." + config.Kind + ".inventory.json")
		var rows []importedScan
		if err != nil || json.Unmarshal(data, &rows) != nil {
			return nil, errors.Join(err, errors.New("whole-file scanner inventory unavailable"))
		}
		for _, row := range rows {
			if _, duplicate := whole[row.Artifact]; duplicate {
				return nil, errors.New("duplicate whole-file scanner result")
			}
			whole[row.Artifact] = row
		}
	}
	rows := make([]importedScan, len(files))
	for i, file := range files {
		rows[i] = importedScan{Artifact: file.Artifact, ArtifactSHA256: file.SHA256,
			Status: "NOT_RUN", Reason: "Scan was cancelled before this file. The original remains available."}
		if len(file.Chunks) > 0 {
			row, ok := whole[file.Artifact]
			if !ok || row.ArtifactSHA256 != file.ReceiptSHA256 || row.PayloadSHA256 != file.SHA256 {
				return nil, errors.New("whole-file scan does not match the saved input inventory")
			}
			rows[i] = row
			delete(whole, file.Artifact)
		}
	}
	if len(whole) != 0 {
		return nil, errors.New("whole-file scanner inventory contains an unexpected file")
	}
	limit := 1
	switch config.Kind {
	case "clamav":
		limit = 128
	case "yara-x":
		// Reuse the compiled rules while keeping the worker's CPU and output budgets bounded.
		limit = 16
	}
	retryUntil := 0
	for offset := 0; offset < len(files) && ctx.Err() == nil; {
		if len(files[offset].Chunks) > 0 {
			offset++
			continue
		}
		available, err := storage.AvailableBytes(v.Root)
		if err != nil || available < apkFinalizationReserve+(32<<20) {
			for i := offset; i < len(files); i++ {
				if len(files[i].Chunks) == 0 {
					rows[i].Status, rows[i].Reason = "BLOCKED", "Insufficient verified disk space for scanner output and case finalization. The original remains available."
				}
			}
			break
		}
		end, size := offset, int64(0)
		inputs := make(map[string][]byte)
		positions := make(map[string]int)
		batchLimit := limit
		if offset < retryUntil {
			batchLimit = 1
		}
		for end < len(files) && end-offset < batchLimit {
			file := files[end]
			if len(file.Chunks) > 0 || size+file.Size > 64<<20 && end > offset {
				break
			}
			data, err := v.ReadVerified(file.Artifact)
			if err != nil {
				return nil, err
			}
			inputs[file.Artifact], positions[file.Artifact] = data, end
			size += int64(len(data))
			end++
		}
		result := engines.ScanCaptured(ctx, *c.PythonSandbox, config, inputs, time.Now().UTC())
		// A failed worker cannot account for any member. Save its diagnostics and
		// give each member one isolated attempt while storage remains available.
		retry := config.Kind == "yara-x" && len(inputs) > 1 && result.Status == "FAILED" && ctx.Err() == nil
		artifactBase := fmt.Sprintf("qf.%s.%04d", config.Kind, offset)
		if retry {
			artifactBase += ".batch"
		}
		artifact := artifactBase + ".json"
		counts := make(map[string]int)
		for i := range result.Findings {
			finding := &result.Findings[i]
			finding.ID = fmt.Sprintf("%s-qf-%04d-%d", config.Kind, positions[finding.Artifact], counts[finding.Artifact])
			counts[finding.Artifact]++
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			return nil, err
		}
		if err = v.Put(artifact, encoded); err != nil {
			return nil, err
		}
		if retry {
			retryUntil = end
			continue
		}
		resultDigest := fmt.Sprintf("%x", sha256.Sum256(encoded))
		for i := offset; i < end; i++ {
			rows[i].Status, rows[i].Reason, rows[i].Result = result.Status, result.Reason, artifact
			rows[i].ResultSHA256 = resultDigest
		}
		if result.Status == "COMPLETED" || result.Status == "PARTIAL" {
			for _, item := range result.Artifacts {
				index, present := positions[item.Artifact]
				if present {
					rows[index].recordOutcome(item, result.Reason, config.Kind)
				}
			}
		}
		appendAssessedFindings(r, result.Findings, nativeAssessment(config, artifact))
		offset = end
	}
	return rows, nil
}
