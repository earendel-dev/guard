package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/scheduler"
	"github.com/earendel-dev/guard/core/vault"
)

// analyzeLargeAPKNative scans the whole authenticated APK independently from
// the ordinary artifact batches. The finding cites its signed preservation receipt.
func analyzeLargeAPKNative(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, files []apkSignatureInput, progress func(int), notify func(scheduler.Decision)) error {
	return analyzeLargeNative(ctx, c, r, v, log, files, "apk-large", "large APK", progress, notify)
}

func analyzeLargeNative(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, files []apkSignatureInput, checkPrefix, fileLabel string, progress func(int), notify func(scheduler.Decision)) error {
	plans := largePlans(files, checkPrefix)
	if len(plans) == 0 {
		return nil
	}
	batches, err := runNativeFileQueue(ctx, c, v, plans, notify, progress)
	if err != nil {
		return err
	}
	return recordLargeNative(ctx, c, r, v, log, plans, batches, checkPrefix, fileLabel)
}

func largePlans(files []apkSignatureInput, checkPrefix string) []nativePlan {
	findingPrefix := checkPrefix
	artifactPrefix := "native.large"
	if checkPrefix == "disk-image-files-large" {
		artifactPrefix = "disk-files.large"
	}
	if checkPrefix == "apk-large" {
		findingPrefix = "large-apk"
	}
	plans := []nativePlan{}
	for i := range files {
		if files[i].large != nil {
			plans = append(plans, nativePlan{output: &nativeOutput{len(plans), artifactPrefix, findingPrefix + "-"}, record: fmt.Sprintf("%s.%04d.schedule.json", artifactPrefix, len(plans)), file: &files[i], size: files[i].size})
		}
	}
	return plans
}

func recordLargeNative(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, plans []nativePlan, batches []nativeBatch, checkPrefix, fileLabel string) error {
	artifactPrefix := plans[0].output.prefix
	rows := map[string][]importedScan{}
	for count, plan := range plans {
		file := plan.file
		batch := batches[count]
		for _, engine := range c.NativeEngines {
			item := batch.missing(engine.Kind)
			item.Artifact, item.ArtifactSHA256, item.PayloadSHA256 = file.name, file.large.ReceiptSHA256, file.hash
			if ctx.Err() != nil {
				item.Status, item.Reason = "NOT_RUN", "Analysis cancelled; complete original retained"
			}
			if c.PythonSandbox == nil {
				item.Reason = "The isolated whole-file scanning profile is unavailable"
			}
			result, receipt, err := batch.readResult(v, engine.Kind)
			if err != nil {
				return err
			}
			if receipt.name != "" {
				item.Status, item.Reason = result.Status, result.Reason
				if len(result.Artifacts) == 1 && result.Artifacts[0].Artifact == file.name {
					item.recordOutcome(result.Artifacts[0], result.Reason, engine.Kind)
				}
				item.Result, item.ResultSHA256 = receipt.name, receipt.digest
				assessment := nativeAssessment(engine, item.Result)
				assessment.ConfidenceRationale = "The rule matched a file reconstructed in full from encrypted chunks. The preservation receipt records its hash."
				appendAssessedFindings(r, result.Findings, assessment)
			}
			rows[engine.Kind] = append(rows[engine.Kind], item)
		}
	}
	count := len(plans)
	for _, kind := range []string{"yara", "yara-x", "clamav"} {
		check := model.Check{ID: checkPrefix + "-" + kind, Tool: kind, Status: "NOT_AVAILABLE", Reason: "No reviewed engine is enrolled for this check"}
		if files := rows[kind]; len(files) != 0 {
			statuses := map[string]int{}
			for _, file := range files {
				statuses[file.Status]++
			}
			check.Status = "PARTIAL"
			for status, occurrences := range statuses {
				if occurrences == count {
					check.Status = status
				}
			}
			check.Reason = fmt.Sprintf("%d of %d %s payloads completed the whole-file scan. See the per-file evidence for limits and engine outcomes.", statuses["COMPLETED"], count, fileLabel)
			recordClamAVTiming(ctx, &check, statuses["COMPLETED"]+statuses["PARTIAL"] > 0)
			check.Scanner = &model.ScannerCoverage{
				Eligible: count, Completed: statuses["COMPLETED"], Limited: statuses["PARTIAL"],
				Unprocessed: count - statuses["COMPLETED"] - statuses["PARTIAL"],
			}
			recordMemberChecks(&check, files)
			check.Artifact = artifactPrefix + "." + kind + ".inventory.json"
			raw, err := json.Marshal(files)
			if err != nil {
				return err
			}
			if err = v.Put(check.Artifact, raw); err != nil {
				return err
			}
			check.ArtifactSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
		}
		r.Checks = append(r.Checks, check)
		if err := log.Append("analysis", check.ID, check.Status); err != nil {
			return err
		}
	}
	return nil
}

// Archive scanners repeatedly seek across encrypted chunks. Prefer a single
// authenticated sealed snapshot within the existing memory admission limits.
func openNativeAPK(ctx context.Context, v *vault.Vault, file apkSignatureInput) (*process.EvidenceArchive, error) {
	if file.large != nil && file.size <= process.MaxMemoryAPKBytes {
		snapshot, err := process.NewWholeAPKSnapshot(ctx, file.size, func(w io.Writer) error {
			return copyAPKSignatureSource(ctx, v, file, w)
		})
		if !errors.Is(err, process.ErrWholeAPKMemory) {
			return snapshot, err
		}
	}
	return openWholeAPK(ctx, v, file)
}
