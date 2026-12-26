package investigation

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/policy"
	"github.com/earendel-dev/guard/core/scheduler"
	"github.com/earendel-dev/guard/core/vault"
)

func completeBasicNative(artifacts map[string][]byte) bool {
	for _, op := range policy.Operations() {
		if len(bytes.TrimSpace(artifacts[string(op)+".txt"])) == 0 {
			return false
		}
	}
	return true
}

func (s *Service) analyzeNative(ctx context.Context, report *model.Report, v *vault.Vault, log *audit.Log, artifacts map[string][]byte) error {
	if err := checkpointOfflineIntegrity(ctx); err != nil {
		return err
	}
	if len(s.config.NativeEngines) > 0 && s.config.PythonSandbox != nil {
		s.progressTo("ANALYSIS_NATIVE_SCHEDULED")
		for _, engine := range s.config.NativeEngines {
			if err := log.Append("analysis", engine.Kind, "STARTED"); err != nil {
				return err
			}
		}
	}
	batch, err := scheduleNative(ctx, s.config, v, artifacts, s.nativeAdmissionProgress)
	if err != nil {
		return err
	}
	if batch.Stored {
		check := model.Check{ID: "native-resource-scheduling", Status: "COMPLETED", Reason: "Linux native admission only: bounded worker slots, memory/storage reservations, CPU/memory backpressure and named-resource ownership", Tool: "guard-native-scheduler/0.1", Artifact: "native.scheduling.json"}
		if batch.Failure != "" {
			check.Status = "BLOCKED"
			check.Reason = batch.Failure
		} else {
			for _, result := range batch.Scheduling {
				if result.Status != "COMPLETED" {
					check.Status = "PARTIAL"
					check.Reason = "Some native workers failed or were not admitted; completed results retained; inspect complete scheduling record"
				}
			}
		}
		report.Checks = append(report.Checks, check)
	}
	for _, kind := range []string{"yara", "clamav", "yara-x"} {
		check := model.Check{ID: kind, Status: "NOT_AVAILABLE", Reason: "No reviewed native engine/rules enrolled; no detection claim", Tool: kind}
		var enrolled *engines.CapturedConfig
		for i := range s.config.NativeEngines {
			if s.config.NativeEngines[i].Kind == kind {
				enrolled = &s.config.NativeEngines[i]
			}
		}
		if enrolled != nil {
			check.Status, check.Reason = "BLOCKED", "Native engines require the Linux OS sandbox; no ordinary-process fallback"
			if result, ran := batch.Results[kind]; ran {
				check.Status, check.Reason = result.Status, result.Reason
				recordClamAVTiming(ctx, &check, result.Status == "COMPLETED" || result.Status == "PARTIAL")
				if check.Status == "COMPLETED" && !completeBasicNative(artifacts) {
					check.Status = "PARTIAL"
					check.Reason += "; mandatory acquisition artifacts unavailable"
				}
				data, err := json.Marshal(result)
				if err != nil {
					return err
				}
				check.Artifact = kind + ".analysis.json"
				if err = v.Put(check.Artifact, data); err != nil {
					return err
				}
				appendAssessedFindings(report, result.Findings, nativeAssessment(*enrolled, check.Artifact))
			} else if ctx.Err() != nil {
				check.Status, check.Reason = "NOT_RUN", "Session cancelled before native result completion"
			} else if batch.Failure != "" {
				check.Reason = batch.Failure
			} else if scheduled, exists := batch.Scheduling[kind]; exists {
				check.Status = scheduled.Status
				if check.Status == "COMPLETED" {
					check.Status = "FAILED"
				}
				check.Reason = "Native scheduling/worker did not produce a valid result: " + scheduled.Error
			}
		}
		report.Checks = append(report.Checks, check)
		if err := log.Append("analysis", kind, check.Status); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) nativeAdmissionProgress(decision scheduler.Decision) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tamperBlocked {
		s.progress = "RUNTIME_REVIEW_REQUIRED"
		return
	}
	if decision.Snapshot != nil {
		s.nativeAvailableMiB = decision.Snapshot.AvailableMemoryMiB
	}
	s.nativeActive = decision.Running
	switch decision.Kind {
	case "DEFERRED":
		s.progress = "RESOURCE_BACKPRESSURE_NATIVE"
	case "ADMITTED":
		s.progress = "ANALYSIS_NATIVE_SCHEDULED"
	case "FINISHED":
		if decision.Running == 0 && decision.Pending == 0 {
			s.nativeAvailableMiB = 0
		}
	}
}
