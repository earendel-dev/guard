package investigation

import (
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

func TestPackageCorroborationRequiresExactIndependentArtifact(t *testing.T) {
	when := time.Now().UTC()
	r := &model.Report{Checks: []model.Check{{Artifact: "accessibility.txt", Finished: &when}}}
	appendAssessedFindings(r, []model.Finding{{ID: "exact", Artifact: "packages.txt"}, {ID: "suffix", Artifact: "packages.txt"}}, indicatorAssessment("fixture/1", "ioc.analysis.json", "ioc.provenance.json", database.Source{}, true))
	packages := map[string]string{"exact": "com.fixture", "suffix": "com.fi"}
	settings := modules.PostureSetting{State: "REPORTED", Components: []string{"com.fixture/com.fixture.Service"}}
	corroboratePackageIOCs(r.Findings, packages, settings)
	if r.Findings[0].Assessment.Corroboration == nil || r.Findings[1].Assessment.Corroboration != nil {
		t.Fatal("a prefix was accepted or the exact reference was missed")
	}
	entries := []vault.Entry{
		{Name: "packages.txt", SHA256: "packages-digest"},
		{Name: "ioc.analysis.json", SHA256: "analysis-digest"},
		{Name: "ioc.provenance.json", SHA256: "source-digest"},
		{Name: "posture.json", SHA256: "posture-digest"},
		{Name: "accessibility.txt", SHA256: "accessibility-digest"},
	}
	bindFindingEvidence(r, entries)
	assessment := r.Findings[0].Assessment
	related := assessment.Corroboration
	if related == nil || related.Relation != model.AccessibilityPackageReference || related.ArtifactSHA256 != "accessibility-digest" || related.AcquiredAt == nil || !related.AcquiredAt.Equal(when) {
		t.Fatalf("original or acquisition time not bound: %+v", related)
	}
	bindFindingEvidence(r, entries[:len(entries)-1])
	if assessment.Corroboration != nil || assessment.Classification != model.ConfirmedIndicatorMatch {
		t.Fatal("unpreserved corroboration survived or changed the independently verified finding")
	}
}

func TestFindingAssessmentRequiresBothOriginalAndProvenance(t *testing.T) {
	report := &model.Report{Host: map[string]any{"trust": "TRUSTED"}, Checks: []model.Check{{Status: "COMPLETED"}}}
	findings := []model.Finding{
		{ID: "known", Artifact: "source.txt", Assessment: &model.FindingAssessment{Classification: "WORKER_VALUE"}},
		{ID: "missing", Artifact: "unpreserved.txt"},
	}
	source := database.Source{Publisher: "Fixture", Version: "1"}
	appendAssessedFindings(report, findings, indicatorAssessment("fixture/1", "analysis.json", "provenance.json", source, true))
	entries := []vault.Entry{{Name: "source.txt", SHA256: "source-digest"}, {Name: "analysis.json", SHA256: "analysis-digest"}, {Name: "provenance.json", SHA256: "provenance-digest"}}
	bindFindingEvidence(report, entries)
	first, second := report.Findings[0].Assessment, report.Findings[1].Assessment
	if first.Classification != model.ConfirmedIndicatorMatch || first.ArtifactSHA256 != "source-digest" || second.Classification != model.FindingInconclusive || second.ArtifactSHA256 != "" {
		t.Fatalf("unexpected binding: %+v; %+v", first, second)
	}
	report.Finalize()
	if report.Conclusion != "INCONCLUSIVE" || findings[0].Assessment.Classification != "WORKER_VALUE" {
		t.Fatal("unbound evidence was accepted or worker output was altered")
	}
	bindFindingEvidence(report, entries[:2])
	if first.Classification != model.FindingInconclusive {
		t.Fatal("missing signed-source provenance did not downgrade finding")
	}
}
