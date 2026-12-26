package model

import (
	"encoding/json"
	"fmt"
)

const MaxSummaryFindings = 4096
const MaxSummaryFindingBytes = 8 << 20
const findingBindingReserve = 1024

// FindingCoverage counts summary omissions independently of complete engine records.
type FindingCoverage struct {
	Observed        int                              `json:"observed"`
	Included        int                              `json:"included"`
	Omitted         int                              `json:"omitted"`
	SourceIntegrity string                           `json:"source_integrity"`
	Sources         map[string]FindingSourceCoverage `json:"sources"`
}

type FindingSourceCoverage struct {
	Observed int    `json:"observed"`
	Included int    `json:"included"`
	Omitted  int    `json:"omitted"`
	SHA256   string `json:"sha256,omitempty"`
}

// AppendFinding limits only the report summary. Callers preserve the complete
// engine result before calling; the assessment identifies that result artifact.
// Execution order is retained, without implying severity ranking.
func (r *Report) AppendFinding(finding Finding) {
	if !r.findingsMeasured {
		r.findingsMeasured = true
		if len(r.Findings) > 0 && r.FindingCoverage == nil {
			existing := r.Findings
			r.Findings = nil
			for _, row := range existing {
				r.AppendFinding(row)
			}
		} else {
			for _, existing := range r.Findings {
				raw, _ := json.Marshal(existing)
				r.findingBytes += len(raw) + findingBindingReserve
			}
		}
	}
	if r.FindingCoverage == nil {
		r.FindingCoverage = &FindingCoverage{Sources: map[string]FindingSourceCoverage{}, SourceIntegrity: "NOT_ASSESSED"}
	}
	coverage := r.FindingCoverage
	if coverage.Sources == nil {
		coverage.Sources = map[string]FindingSourceCoverage{}
	}
	source := ""
	if finding.Assessment != nil {
		source = finding.Assessment.AnalysisArtifact
	}
	row := coverage.Sources[source]
	row.Observed++
	coverage.Observed++
	raw, err := json.Marshal(finding)
	cost := len(raw) + findingBindingReserve
	if err == nil && len(r.Findings) < MaxSummaryFindings && cost <= MaxSummaryFindingBytes-r.findingBytes {
		r.Findings = append(r.Findings, finding)
		r.findingBytes += cost
		row.Included++
		coverage.Included++
	} else {
		row.Omitted++
		coverage.Omitted++
	}
	coverage.Sources[source] = row
	coverage.SourceIntegrity = "NOT_ASSESSED"
}

func (r *Report) recordFindingCoverageCheck() {
	c := r.FindingCoverage
	check := Check{ID: "finding-summary-coverage", Status: "PARTIAL", Tool: "guard-report", Artifact: "report.json",
		Reason: fmt.Sprintf("The report summary includes %d of %d engine observations; %d are omitted from this summary. Review the complete preserved analysis artifacts listed in finding_coverage.sources and the full case export. Summary order is not a severity ranking. Analysis artifact integrity: %s.", c.Included, c.Observed, c.Omitted, c.SourceIntegrity)}
	for i := range r.Checks {
		if r.Checks[i].ID == check.ID {
			r.Checks[i] = check
			return
		}
	}
	r.Checks = append(r.Checks, check)
}
