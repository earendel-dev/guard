package model

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestFindingSummaryCountAndByteBoundsRemainInconclusive(t *testing.T) {
	r := &Report{Host: map[string]any{"trust": "TRUSTED"}, Checks: []Check{{Status: "COMPLETED"}}}
	for i := 0; i < MaxSummaryFindings+3; i++ {
		r.AppendFinding(Finding{ID: fmt.Sprint(i), Detail: "Inert observation", Assessment: &FindingAssessment{AnalysisArtifact: "engine.json"}})
	}
	c := r.FindingCoverage
	if len(r.Findings) != MaxSummaryFindings || c.Included != MaxSummaryFindings || c.Observed != MaxSummaryFindings+3 || c.Omitted != 3 || c.Sources["engine.json"].Omitted != 3 {
		t.Fatal("count bound lost observations", c)
	}
	c.SourceIntegrity = "COMPLETED"
	r.Finalize()
	r.Finalize()
	if r.Conclusion != "INCONCLUSIVE" || len(r.Checks) != 2 || r.Checks[1].Status != "PARTIAL" {
		t.Fatal("limited summary became complete or repeated its coverage check", r)
	}
	r = &Report{}
	r.AppendFinding(Finding{Detail: strings.Repeat("<", 2<<20), Assessment: &FindingAssessment{AnalysisArtifact: "large.json"}})
	if len(r.Findings) != 0 || r.FindingCoverage.Omitted != 1 {
		t.Fatal("JSON escape expansion bypassed the byte bound")
	}
	r.AppendFinding(Finding{Detail: "Small later record", Assessment: &FindingAssessment{AnalysisArtifact: "small.json"}})
	if len(r.Findings) != 1 || r.FindingCoverage.Observed != 2 || r.FindingCoverage.Sources["large.json"].Omitted != 1 || r.FindingCoverage.Sources["small.json"].Included != 1 {
		t.Fatal("a large omission hid all later observations")
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > MaxSummaryFindingBytes {
		t.Fatal("summary serialization exceeded its bound", err)
	}
}

func TestUnverifiedFindingSourcesCannotBecomeComplete(t *testing.T) {
	r := &Report{Host: map[string]any{"trust": "TRUSTED"}, Checks: []Check{{Status: "COMPLETED"}}}
	r.AppendFinding(Finding{Detail: "Synthetic", Assessment: &FindingAssessment{AnalysisArtifact: "missing.json"}})
	r.Finalize()
	if r.Conclusion != "INCONCLUSIVE" || r.Checks[len(r.Checks)-1].ID != "finding-summary-coverage" {
		t.Fatal("unverified full result was accepted")
	}
}
