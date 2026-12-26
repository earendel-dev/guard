package model

import (
	"slices"
	"testing"
)

func TestAssessmentLimitsSurviveEarlyReturnsAndReplay(t *testing.T) {
	for _, checks := range [][]Check{nil, {{Status: "PARTIAL"}}, {{Status: "COMPLETED"}}} {
		r := Report{Checks: checks, Host: map[string]any{"trust": "TRUSTED"}, Limitations: []string{"Input scope"}}
		r.Finalize()
		r.Finalize()
		if len(r.Limitations) != 1+len(assessmentLimits) || r.Limitations[0] != "Input scope" || !slices.Equal(r.Limitations[1:], assessmentLimits[:]) {
			t.Fatalf("missing or duplicate limits: %v", r.Limitations)
		}
	}
}

// TestMissingCoverageCannotBecomeClean protects the final reporting invariant.
func TestMissingCoverageCannotBecomeClean(t *testing.T) {
	for _, status := range []string{"PARTIAL", "FAILED", "BLOCKED", "NOT_SUPPORTED", "NOT_AVAILABLE", "NOT_RUN", "INCONCLUSIVE"} {
		r := Report{Host: map[string]any{"trust": "TRUSTED"}, Checks: []Check{{Status: status}}}
		r.Finalize()
		if r.Conclusion != "INCONCLUSIVE" {
			t.Fatal(status)
		}
	}
	r := Report{Host: map[string]any{"trust": "UNKNOWN"}, Checks: []Check{{Status: "COMPLETED"}}}
	r.Finalize()
	if r.Conclusion != "INCONCLUSIVE" {
		t.Fatal("unknown host trusted")
	}
}

func TestContradictoryCoverageStaysInconclusive(t *testing.T) {
	valid := Check{ID: "yara", Status: "COMPLETED"}
	for _, checks := range [][]Check{
		{valid, valid}, {{Status: "COMPLETED"}},
		{{ID: "clamav", Status: "COMPLETED", Scanner: &ScannerCoverage{Eligible: 2, Completed: 1, Limited: 1}}},
		{{ID: "yara", Status: "COMPLETED", Scanner: &ScannerCoverage{Eligible: 1, Completed: 1, Unprocessed: 1}}},
	} {
		r := Report{Host: map[string]any{"trust": "TRUSTED"}, Checks: checks}
		r.Finalize()
		if r.Conclusion != "INCONCLUSIVE" {
			t.Fatal("contradictory coverage accepted")
		}
	}
}
