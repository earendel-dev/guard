package reporting

import (
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/model"
)

func TestAISummaryUsesFixedVocabulary(t *testing.T) {
	const private = "owner@example.invalid"
	r := model.Report{
		CaseID: private, Version: private, Conclusion: private, Device: map[string]string{"serial": private},
		Host: map[string]any{"name": private}, Limitations: []string{private},
		Checks: []model.Check{
			{ID: "mvt", Status: "PARTIAL", Reason: private, Tool: private, Artifact: private, ArtifactSHA256: private},
			{ID: "yara", Status: private}, {ID: private, Status: "COMPLETED"},
			{ID: "androidqf-import", Status: "COMPLETED"},
			{ID: "source-acquisition-hashes", Status: "FAILED", Reason: private},
			{ID: "androidqf-apk-signatures", Status: "PARTIAL"},
			{ID: "androidqf-dex-derivation", Status: "PARTIAL"},
			{ID: "androidqf-apk-dex-ioc", Status: "NOT_RUN"},
			{ID: "androidqf-dex-yara", Status: "BLOCKED"},
			{ID: "androidqf-dex-yara-x", Status: "PARTIAL"},
			{ID: "androidqf-dex-clamav", Status: "NOT_AVAILABLE"},
		},
		Findings: []model.Finding{
			{ID: private, Title: private, Detail: private, Artifact: private, Assessment: &model.FindingAssessment{
				Classification: model.ConfirmedIndicatorMatch, Source: private, Tool: private, NextStep: private}},
			{Assessment: &model.FindingAssessment{Classification: private}},
		},
		FindingCoverage: &model.FindingCoverage{Omitted: 3},
	}
	got := AISummary(r)
	if strings.Contains(got, private) {
		t.Fatal("summary exposed private data")
	}
	for _, expected := range []string{"Conclusion: INCONCLUSIVE", "CONFIRMED_INDICATOR_MATCH: 1", "UNCLASSIFIED: 1",
		"Omitted observations: 3", "mvt: PARTIAL", "yara: UNKNOWN", "\n- clamav: NOT_RECORDED",
		"androidqf-import: COMPLETED", "source-acquisition-hashes: FAILED", "androidqf-apk-signatures: PARTIAL",
		"androidqf-dex-derivation: PARTIAL", "androidqf-apk-dex-ioc: NOT_RUN", "androidqf-dex-yara: BLOCKED",
		"androidqf-dex-yara-x: PARTIAL", "androidqf-dex-clamav: NOT_AVAILABLE"} {
		if !strings.Contains(got, expected) {
			t.Errorf("summary missing %q", expected)
		}
	}
}

func TestSummaryPreservesHealthAndSafety(t *testing.T) {
	text := AISummary(model.Report{Checks: []model.Check{{ID: "database-health", Status: "PARTIAL"}, {ID: "mvt-ioc-freshness", Status: "BLOCKED"}}})
	for _, part := range []string{"database-health: PARTIAL", "mvt-ioc-freshness: BLOCKED", "No result proves a phone is safe", "separate trusted device"} {
		if !strings.Contains(text, part) {
			t.Fatal(part)
		}
	}
}

func TestCoverageSummaryExcludesFreeFormLabels(t *testing.T) {
	text := AISummary(model.Report{Checks: []model.Check{
		{ID: "database-health", Status: "PARTIAL", ReasonCode: "STALE"},
		{ID: "spyware-ioc", Status: "PARTIAL", IOC: &model.IOCCoverage{Supported: 3, Incomplete: 1, Types: map[string]model.PatternCount{"private@example.org": {Supported: 1}, "app:cert.sha256": {Supported: 2, Incomplete: 1}}}},
		{ID: "package-signatures", ReasonCode: "APK_V2_DECLARATION_MISMATCH"},
	}})
	if strings.Contains(text, "private@") || !strings.Contains(text, "app:cert.sha256: 1 available, 1 incomplete") || !strings.Contains(text, "freshness: STALE") || !strings.Contains(text, "declares a missing v2") {
		t.Fatal("invalid aggregate coverage")
	}
}

func TestSummaryLargeFilesAndSourceDate(t *testing.T) {
	text := AISummary(model.Report{Checks: []model.Check{
		{ID: "mvt-ioc-freshness", Status: "PARTIAL", ReasonCode: "STALE", IndicatorDate: "2022-06-13"},
		{ID: "database-health", Status: "PARTIAL", ReasonCode: "STALE", IndicatorDate: "2022-06-13 private data"},
		{ID: "import-large-clamav", Status: "COMPLETED", Scanner: &model.ScannerCoverage{Eligible: 7, Completed: 4, Limited: 1, Unprocessed: 2}},
		{ID: "apk-large-yara", Status: "COMPLETED", Scanner: &model.ScannerCoverage{Eligible: 4, Completed: 4}},
	}})
	if strings.Contains(text, "private") || strings.Count(text, "2022-06-13") != 1 || !strings.Contains(text, "import-large-clamav: INCONCLUSIVE") || !strings.Contains(text, "4 completed, 1 limited, 2 unprocessed of 7 eligible") || !strings.Contains(text, "apk-large-yara: COMPLETED") {
		t.Fatal(text)
	}
}

func TestProcessSnapshotSummaryProtectsNames(t *testing.T) {
	text := AISummary(model.Report{Findings: []model.Finding{{Artifact: "processes.txt", Detail: "private.test.process", Assessment: &model.FindingAssessment{Classification: model.UncorroboratedAnomaly}}}})
	if strings.Contains(text, "private.test.process") || !strings.Contains(text, "A name alone") || !strings.Contains(text, "UNCORROBORATED_ANOMALY: 1") {
		t.Fatal("missing caution or private process name disclosed")
	}
}

func TestSummaryClamAVTimingOnlyUsesFixedValues(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{{"EXTENDED", "EXTENDED"}, {"STANDARD", "STANDARD"}, {"", "NOT_RECORDED"}, {"private-input", "NOT_RECORDED"}} {
		got := AISummary(model.Report{Checks: []model.Check{{ID: "apk-large-clamav", Status: "PARTIAL", ClamAVTiming: tc.mode}}})
		if strings.Contains(got, "private-input") || !strings.Contains(got, "ClamAV timing: "+tc.want) {
			t.Errorf("timing %q", tc.mode)
		}
	}
}

func TestSummarySeparatesSupplementalChecksAndSourceAge(t *testing.T) {
	report := model.Report{Checks: []model.Check{
		{ID: "spyware-ioc", Status: "PARTIAL", IOC: &model.IOCCoverage{Supported: 50, Incomplete: 20, Historical: &model.HistoricalJARCoverage{APKs: 2, Patterns: 15, Matches: 1}}},
		{ID: "apk-large-clamav", Status: "PARTIAL", Scanner: &model.ScannerCoverage{Eligible: 4, Completed: 1, Limited: 3, ArchivesChecked: 3, ArchivesConsistent: 2, VerifiedMembers: 21}},
		{ID: "mvt-ioc-freshness", ReasonCode: "STALE", Status: "PARTIAL", IndicatorDate: "2022-08-01", CatalogCollections: 2, LatestIndicatorDate: "2026-12-01", CatalogReviewDate: "2026-12-13", CatalogMatchedAt: "2026-12-15T10:00:00Z"},
	}}
	summary := AISummary(report)
	for _, want := range []string{"30 rules with available inputs, 20 incomplete", "15 rules for 2 APKs with 1 contextual matches", "1 completed, 3 limited", "ZIP checks passed for 2 of 3", "freshness: STALE", "matched upstream at 2026-12-15T10:00:00Z"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("missing %q", want)
		}
	}
	report.Checks[0].IOC.Historical.Patterns = 1000
	report.Checks[1].Scanner.ArchivesConsistent = 5
	report.Checks[2].CatalogMatchedAt = "2026-12-15T10:00:00Z private"
	summary = AISummary(report)
	if strings.Contains(summary, "private") || strings.Contains(summary, "matched upstream") || strings.Contains(summary, "Separate API 23") || strings.Contains(summary, "ZIP checks passed") {
		t.Fatal("unvalidated counts or receipt")
	}
}
