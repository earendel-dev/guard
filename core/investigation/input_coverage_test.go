package investigation

import (
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"strings"
	"testing"
)

func TestRequiredInputsCannotBeReplacedByLogs(t *testing.T) {
	text := map[string]string{}
	files := map[string][]byte{}
	for _, op := range acquisitionOperations(false) {
		text[string(op)] = "record"
		files[string(op)+".txt"] = []byte("record")
	}
	if !completeBasicNative(files) || !completeAcquisition(text, false, nil, false) || replayExtended(text, nil, nil) {
		t.Fatal("basic inputs misclassified")
	}
	delete(text, "packages")
	delete(files, "packages.txt")
	text["processes"] = "snapshot"
	files["processes.txt"] = []byte("snapshot")
	if completeAcquisition(text, false, nil, false) || completeBasicNative(files) || !replayExtended(text, nil, nil) {
		t.Fatal("process list substituted for packages")
	}
	if !replayExtended(nil, &model.Acquisition{ExtendedConsent: true}, nil) {
		t.Fatal("lost extended scope after failed collection")
	}
	for _, op := range acquisitionOperations(true) {
		text[string(op)] = "record"
	}
	if !completeAcquisition(text, true, nil, false) || completeAcquisition(text, true, nil, true) {
		t.Fatal("missing requested APKs")
	}
	preserved := false
	if completeAcquisition(text, true, &apkCapture{Complete: true, PreservationComplete: &preserved}, true) {
		t.Fatal("missing APK accepted")
	}
	text["logcat"] = " \r\n"
	if completeAcquisition(text, true, nil, false) {
		t.Fatal("blank log accepted")
	}
}

func TestLogReferenceRetainsProvenanceWithoutConfirmation(t *testing.T) {
	var r model.Report
	a := model.FindingAssessment{Tool: "fixture", AnalysisArtifact: "ioc.analysis.json", Classification: model.ConfirmedIndicatorMatch, Match: "EXACT"}
	appendIOCFindings(&r, modules.IOCResponse{Findings: []model.Finding{{ID: "first", Artifact: "logcat-crash.txt"}, {ID: "next", Artifact: "packages.txt"}}}, a)
	if len(r.Findings) != 2 {
		t.Fatal("observations lost")
	}
	log := r.Findings[0].Assessment
	if log.Classification != model.UncorroboratedAnomaly || log.Match != "CONTEXTUAL" || log.AnalyzedAt.IsZero() || log.NextStep == "" || log.AnalysisArtifact != a.AnalysisArtifact {
		t.Fatal("incorrect log reference")
	}
	if r.Findings[1].Assessment.Classification != model.ConfirmedIndicatorMatch {
		t.Fatal("changed unrelated match")
	}
}

func TestProcessSnapshotKeepsIndicatorWithoutAttribution(t *testing.T) {
	for _, name := range []string{"gatekeeperd", "other.fixture"} {
		t.Run(name, func(t *testing.T) {
			var r model.Report
			a := model.FindingAssessment{Tool: "stix2-ioc/0.9.0", AnalysisArtifact: "ioc.analysis.json", ProvenanceArtifact: "ioc.provenance.json", Classification: model.ConfirmedIndicatorMatch, Match: "EXACT"}
			input := []model.Finding{
				{ID: "process", Artifact: "processes.txt", Detail: "process:name = " + name},
				{ID: "independent", Artifact: "packages.txt", Detail: "app:id = " + name},
			}
			appendIOCFindings(&r, modules.IOCResponse{Findings: input}, a)
			if len(r.Findings) != 2 || r.Findings[0].Detail != input[0].Detail || r.Findings[0].ID != "process" || r.Findings[0].Artifact != "processes.txt" {
				t.Fatal("process citation lost")
			}
			got := r.Findings[0].Assessment
			if got == nil || got.Classification != model.UncorroboratedAnomaly || got.Match != "CONTEXTUAL" || got.AnalysisArtifact != a.AnalysisArtifact || got.ProvenanceArtifact != a.ProvenanceArtifact || !strings.Contains(got.FalsePositive, "other platforms") || got.NextStep == "" {
				t.Fatal("process snapshot needs contextual review")
			}
			if r.Findings[1].Assessment.Classification != model.ConfirmedIndicatorMatch || r.Findings[1].Assessment.Match != "EXACT" {
				t.Fatal("independent match changed")
			}
		})
	}
}

func TestNumericDomainRequiresReview(t *testing.T) {
	var r model.Report
	a := model.FindingAssessment{Tool: "stix2-ioc/0.10.0", Classification: model.ConfirmedIndicatorMatch, Match: "EXACT"}
	appendIOCFindings(&r, modules.IOCResponse{Findings: []model.Finding{{ID: "one", Artifact: "network.txt"}}, NumericHosts: map[string]string{"one": "192.0.2.4"}}, a)
	if len(r.Findings) != 1 || r.Findings[0].Assessment.Match != "CONTEXTUAL" || r.Findings[0].Assessment.Classification != model.UncorroboratedAnomaly {
		t.Fatal("mislabeled indicator lacks contextual review")
	}
}

func TestAPKSourcePathKeepsIndependentPackageIdentity(t *testing.T) {
	var r model.Report
	a := model.FindingAssessment{Tool: "fixture", AnalysisArtifact: "ioc.analysis.json", Classification: model.ConfirmedIndicatorMatch, Match: "EXACT"}
	appendIOCFindings(&r, modules.IOCResponse{
		Findings:           []model.Finding{{ID: "source", Artifact: "packages.txt"}, {ID: "identity", Artifact: "packages.txt"}},
		PackageFileMatches: map[string]string{"source": "file:path"}, PackageMatches: map[string]string{"identity": "org.example.app"},
	}, a)
	if len(r.Findings) != 2 || r.Findings[0].Assessment.Match != "CONTEXTUAL" || r.Findings[1].Assessment.Match != "EXACT" {
		t.Fatal("package and file references conflated")
	}
}
