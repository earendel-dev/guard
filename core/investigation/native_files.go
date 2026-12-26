package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/scheduler"
	"github.com/earendel-dev/guard/core/vault"
)

// analyzePreservedNative scans bounded windows from the encrypted vault. Batch results retain exact artifact names/digests and resource decisions.
func (s *Service) analyzePreservedNative(ctx context.Context, r *model.Report, v *vault.Vault, log *audit.Log, text map[string]string, capture *apkCapture, apkRequested bool) error {
	names := make([]string, 0, len(text))
	for name := range text {
		names = append(names, name+".txt")
	}
	if capture != nil && len(s.config.NativeEngines) > 0 && ctx.Err() == nil {
		sort.Strings(names)
		if err := saveScanPlan(v, scanPlanRecord{Metadata: names}); err != nil {
			return err
		}
	}
	complete := completeAcquisition(text, true, capture, apkRequested)
	var large []nativePlan
	if capture != nil {
		for _, file := range capture.Files {
			if file.Large == nil {
				names = append(names, file.Artifact)
			}
		}
		large = largePlans(capturedAPKSignatureInputs(capture), "apk-large")
	}
	small, inputs, err := nativePlansForFiles(v, names)
	if err != nil {
		return err
	}
	total := len(names) + len(large)
	plans := append(small, large...)
	for i := range plans {
		plans[i].sealed = s.engineProgress
	}
	batches, err := runNativeFileQueue(ctx, s.config, v, plans, s.nativeAdmissionProgress, func(n int) { s.nativeFileProgress(n, total) })
	if err != nil {
		return err
	}
	if len(large) > 0 {
		if err := recordLargeNative(ctx, s.config, r, v, log, large, batches[len(small):], "apk-large", "large APK"); err != nil {
			return err
		}
	}
	return recordNativeBatches(ctx, s.config, r, v, log, small, batches[:len(small)], inputs, len(names), complete, "")
}

// EngineProgress covers only terminal file rows already sealed in the case.
// No artifact names, detector output or provisional verdicts leave the vault.
type EngineProgress struct {
	Complete int `json:"complete"`
	Limited  int `json:"limited"`
}

func (s *Service) engineProgress(kind string, rows []engines.ArtifactScan) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.nativeOutcomes[kind]
	if !ok || s.tamperBlocked {
		return
	}
	for _, row := range rows {
		switch row.Status {
		case "COMPLETED":
			p.Complete++
		case "PARTIAL":
			p.Limited++
		}
	}
	s.nativeOutcomes[kind] = p
}

func (s *Service) nativeFileProgress(completed, total int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.tamperBlocked {
		s.progress = "ANALYSIS_NATIVE_SCHEDULED"
		s.nativeFileCompleted, s.nativeFileTotal = completed, total
		if completed == 0 {
			s.nativeOutcomes = map[string]EngineProgress{}
			for _, e := range s.config.NativeEngines {
				switch e.Kind {
				case "yara", "yara-x", "clamav":
					s.nativeOutcomes[e.Kind] = EngineProgress{}
				}
			}
		}
	}
}

func analyzeNativeBatches(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, names []string, complete bool, checkPrefix string, progress func(int, int), notify func(scheduler.Decision)) error {
	plans, inputs, err := nativePlansForFiles(v, names)
	if err != nil {
		return err
	}
	batches, err := runNativeFileQueue(ctx, c, v, plans, notify, func(n int) {
		if progress != nil {
			progress(n, len(names))
		}
	})
	if err != nil {
		return err
	}
	return recordNativeBatches(ctx, c, r, v, log, plans, batches, inputs, len(names), complete, checkPrefix)
}

func nativePlansForFiles(v *vault.Vault, names []string) ([]nativePlan, map[string]vault.Entry, error) {
	// Scan metadata and derived code before potentially expensive archives.
	sort.Slice(names, func(i, j int) bool {
		a, b := strings.HasSuffix(names[i], ".apk"), strings.HasSuffix(names[j], ".apk")
		if a != b {
			return !a
		}
		return names[i] < names[j]
	})
	inputs := make(map[string]vault.Entry, len(v.Entries))
	for _, entry := range v.Entries {
		inputs[entry.Name] = entry
	}
	plans := []nativePlan{}
	for offset := 0; offset < len(names); {
		start, total := offset, 0
		for offset < len(names) && offset-start < 128 {
			name := names[offset]
			entry, present := inputs[name]
			if !present || entry.Size < 0 || entry.Size > 32<<20 {
				return nil, nil, fmt.Errorf("invalid preserved native input metadata for %q", name)
			}
			if total+entry.Size > process.NativeBatchBytes {
				break
			}
			total += entry.Size
			offset++
		}
		plans = append(plans, nativePlan{output: &nativeOutput{len(plans), "native", "b"}, record: fmt.Sprintf("native.schedule.%04d.json", len(plans)), names: names[start:offset], size: int64(total)})
	}
	return plans, inputs, nil
}

func recordNativeBatches(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, plans []nativePlan, batches []nativeBatch, inputs map[string]vault.Entry, total int, complete bool, checkPrefix string) error {
	rows := map[string][]importedScan{}
	statuses := map[string]string{}
	observed := map[string]bool{}
	for _, kind := range []string{"yara", "clamav", "yara-x"} {
		statuses[kind] = "NOT_AVAILABLE"
	}
	for _, engine := range c.NativeEngines {
		statuses[engine.Kind] = "COMPLETED"
	}
	for index, plan := range plans {
		batch := batches[index]
		for _, engine := range c.NativeEngines {
			outcomes := map[string]engines.ArtifactScan{}
			row := batch.missing(engine.Kind)
			if ctx.Err() != nil {
				row.Status, row.Reason = "NOT_RUN", "Session cancelled; originals retained"
			}
			result, receipt, err := batch.readResult(v, engine.Kind)
			if err != nil {
				return err
			}
			if receipt.name != "" {
				row.Status, row.Reason = result.Status, result.Reason
				for _, artifact := range result.Artifacts {
					outcomes[artifact.Artifact] = artifact
				}
				row.Result, row.ResultSHA256 = receipt.name, receipt.digest
				appendAssessedFindings(r, result.Findings, nativeAssessment(engine, row.Result))
			}
			for _, name := range plan.names {
				item := row
				item.Artifact = name
				item.ArtifactSHA256 = inputs[name].SHA256
				if outcome, ok := outcomes[name]; ok {
					item.recordOutcome(outcome, row.Reason, engine.Kind)
				}
				rows[engine.Kind] = append(rows[engine.Kind], item)
			}
			if !observed[engine.Kind] {
				statuses[engine.Kind] = row.Status
				observed[engine.Kind] = true
			} else if statuses[engine.Kind] != row.Status {
				statuses[engine.Kind] = "PARTIAL"
			}
		}
	}
	for _, kind := range []string{"yara", "clamav", "yara-x"} {
		check := model.Check{ID: checkPrefix + kind, Status: statuses[kind], Tool: kind, Reason: "No reviewed engine/database enrolled"}
		if check.Status != "NOT_AVAILABLE" {
			if check.Status == "COMPLETED" && (!complete || total == 0) {
				check.Status = "PARTIAL"
			}
			counts := map[string]int{}
			for _, row := range rows[kind] {
				counts[row.Status]++
			}
			recordClamAVTiming(ctx, &check, counts["COMPLETED"]+counts["PARTIAL"] > 0)
			unprocessed := len(rows[kind]) - counts["COMPLETED"] - counts["PARTIAL"]
			check.Scanner = &model.ScannerCoverage{
				Eligible: total, Completed: counts["COMPLETED"], Limited: counts["PARTIAL"], Unprocessed: unprocessed,
			}
			check.Reason = fmt.Sprintf("%d eligible preserved inputs; %d scanner-completed, %d limited, %d unprocessed. Acquisition coverage is reported separately.", total, counts["COMPLETED"], counts["PARTIAL"], unprocessed)
			recordMemberChecks(&check, rows[kind])
			check.Artifact = "native." + check.ID + ".inventory.json"
			raw, err := json.Marshal(rows[kind])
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
