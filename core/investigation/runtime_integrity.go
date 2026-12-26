package investigation

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/guard"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

func (s *Service) checkRuntimeIntegrity(ctx context.Context, monitor *guard.Monitor) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	blocked := s.integrityBlockedLocked()
	s.mu.Unlock()
	if blocked {
		return guard.ErrUntrusted
	}
	return monitor.CheckContext(ctx)
}

func (s *Service) latchIntegrityFailure() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tamperBlocked = true
	s.progress = "RUNTIME_REVIEW_REQUIRED"
	// Preserve the in-memory stop even when the owner storage is unwritable.
	// Such a failure is visible and must never be reported as durable success.
	if s.integrityPersistence != "RECORDED_BLOCK" && s.integrityPersistence != "CHECK_FAILED" {
		s.integrityPersistence = persistIntegrityLatch(s.integrityLatch)
	}
}

func recordRuntimeIntegrity(v *vault.Vault, report *model.Report, log *audit.Log, monitor *guard.Monitor, verificationError error) error {
	check := model.Check{ID: "runtime-file-integrity", Status: "BLOCKED", Reason: "Runtime integrity baseline rejected; new analysis requires review", Tool: "guard-guard/0.2", Artifact: "runtime.integrity.json"}
	var evidence any = map[string]any{"schema": 1, "status": "BASELINE_REJECTED", "reason": "No complete valid integrity baseline"}
	if report.Host == nil {
		report.Host = map[string]any{}
	}
	if monitor != nil {
		snapshot := monitor.Snapshot()
		evidence = snapshot
		report.Host["file_event_monitor"] = snapshot.Events
		check.Status = "COMPLETED"
		check.Reason = fmt.Sprintf("%d pinned files checked with content/descriptor identity and wall/monotonic observations; sampling is not kernel attestation", len(snapshot.Observations))
		if snapshot.Events.Backend == "LINUX_INOTIFY" {
			check.Reason += "; selected-file Linux notifications=" + snapshot.Events.Status
		} else {
			check.Reason += "; file-event notifications unavailable on this platform"
		}
		if snapshot.FirstViolation != nil {
			check.Status = "FAILED"
			phase := "Runtime integrity verification failed"
			if snapshot.LastComplete.IsZero() {
				phase = "Initial pinned-file verification failed"
			}
			check.Reason = fmt.Sprintf("%s (%s). The affected case contains the recorded integrity event.", phase, snapshot.FirstViolation.Kind)
			report.Host["trust"] = "TAMPERING_SUSPECTED"
			report.Limitations = append(report.Limitations, "All collected analysis results remain potentially affected by the integrity failure. The recorded last complete verification and audit timestamps bound observations, not independent host trust. A restart alone is not a new trust assessment.")
		}
	}
	if verificationError != nil && check.Status != "FAILED" {
		check.Status = "BLOCKED"
		check.Reason = "Runtime integrity verification could not complete. New analysis requires review."
		if report.Host["trust"] != "TAMPERING_SUSPECTED" {
			report.Host["trust"] = "DEGRADED"
		}
	}
	if report.Host["trust"] == "TAMPERING_SUSPECTED" && check.Status != "FAILED" {
		check.Status = "FAILED"
		check.Reason = "An integrity stop interrupted work. The current monitor has no component or event time for the stop."
	}
	encoded, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	if err = v.Put(check.Artifact, encoded); err != nil {
		return err
	}
	report.Checks = append(report.Checks, check)
	return log.Append("runtime-integrity", v.ID, check.Status)
}
