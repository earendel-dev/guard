package investigation

import (
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

type mvtFindingSource struct {
	PayloadSHA256 string                       `json:"payload_sha256,omitempty"`
	Artifact      string                       `json:"artifact"`
	SHA256        string                       `json:"sha256"`
	Output        model.FindingOutputReference `json:"output"`
}

func corroboratePackageIOCs(findings []model.Finding, packages map[string]string, setting modules.PostureSetting) {
	if len(packages) == 0 || (setting.State != "REPORTED" && setting.State != "PARTIAL") {
		return
	}
	accessibilityPackages := make(map[string]bool, len(setting.Components))
	for _, component := range setting.Components {
		if pkg, _, ok := strings.Cut(component, "/"); ok && pkg != "" {
			accessibilityPackages[pkg] = true
		}
	}
	for _, finding := range findings {
		assessment := finding.Assessment
		if assessment != nil && assessment.Classification == model.ConfirmedIndicatorMatch &&
			finding.Artifact == "packages.txt" && accessibilityPackages[packages[finding.ID]] {
			assessment.Corroboration = &model.FindingCorroboration{
				Relation: model.AccessibilityPackageReference, Artifact: "accessibility.txt", AnalysisArtifact: "posture.json",
			}
		}
	}
}

func appendAssessedFindings(r *model.Report, findings []model.Finding, assessment model.FindingAssessment) {
	appendAssessedFindingsWithSources(r, findings, assessment, nil)
}

func appendAssessedFindingsWithSources(r *model.Report, findings []model.Finding, assessment model.FindingAssessment, sources map[string]mvtFindingSource) {
	assessment.AnalyzedAt = time.Now().UTC()
	assessment.NextStep = "Review the cited material with a qualified analyst and seek independent corroboration."
	for _, finding := range findings {
		// Classification is assigned by Core, never by a worker response.
		copy := assessment
		if ref, ok := sources[finding.ID]; ok {
			finding.Artifact = ref.Artifact
			copy.OutputReference = &ref.Output
		}
		finding.Assessment = &copy
		r.AppendFinding(finding)
	}
}

func indicatorAssessment(tool, result, provenance string, source database.Source, exact bool) model.FindingAssessment {
	a := model.FindingAssessment{
		Classification:      model.UncorroboratedAnomaly,
		Match:               "CONTEXTUAL",
		Tool:                tool,
		Source:              source.Publisher,
		SourceVersion:       source.Version,
		AnalysisArtifact:    result,
		ProvenanceArtifact:  provenance,
		ConfidenceRationale: "The reviewed tool reported an observation in the supplied input. Independent corroboration is unavailable.",
		FalsePositive:       "An indicator may appear in benign records, historical references or shared infrastructure. Check the context and date.",
	}
	if exact {
		a.Classification, a.Match = model.ConfirmedIndicatorMatch, "EXACT"
		a.ConfidenceRationale = "The pinned matcher found a supported equality match using the signed indicator source. The match alone cannot attribute an infection."
	}
	return a
}

func nativeAssessment(config engines.CapturedConfig, result string) model.FindingAssessment {
	return model.FindingAssessment{
		Classification:      model.UncorroboratedAnomaly,
		Match:               "RULE_BASED",
		Tool:                config.Kind,
		Source:              config.Publisher,
		SourceVersion:       config.Version,
		AnalysisArtifact:    result,
		ConfidenceRationale: "The tool reported a rule or signature match on the cited bytes. The recorded tool output includes its enrolled rule configuration.",
		FalsePositive:       "Benign files may match broad rules or contain shared code. Static matches alone do not establish execution or intent.",
	}
}

func bindFindingEvidence(r *model.Report, entries []vault.Entry) {
	if len(r.Findings) == 0 && r.FindingCoverage == nil {
		return
	}
	hashes := make(map[string]string, len(entries))
	for _, entry := range entries {
		hashes[entry.Name] = entry.SHA256
	}
	if coverage := r.FindingCoverage; coverage != nil {
		coverage.SourceIntegrity = "COMPLETED"
		for source, row := range coverage.Sources {
			row.SHA256 = hashes[source]
			if row.SHA256 == "" {
				coverage.SourceIntegrity = "INCOMPLETE"
			}
			coverage.Sources[source] = row
		}
	}
	acquired := make(map[string]*time.Time)
	for _, check := range r.Checks {
		if check.Artifact != "" && check.Finished != nil {
			acquired[check.Artifact] = check.Finished
		}
	}
	for _, finding := range r.Findings {
		a := finding.Assessment
		if a == nil {
			continue
		}
		a.ArtifactSHA256 = hashes[finding.Artifact]
		a.AcquiredAt = acquired[finding.Artifact]
		if a.ArtifactSHA256 == "" || hashes[a.AnalysisArtifact] == "" || (a.ProvenanceArtifact != "" && hashes[a.ProvenanceArtifact] == "") {
			a.Classification, a.Match = model.FindingInconclusive, "UNVERIFIED"
			a.ConfidenceRationale = "One or more referenced artifacts are absent from the preserved case inventory."
		}
		if related := a.Corroboration; related != nil {
			if a.Classification == model.FindingInconclusive || related.Artifact == finding.Artifact ||
				hashes[related.Artifact] == "" || hashes[related.AnalysisArtifact] == "" {
				a.Corroboration = nil
			} else {
				related.ArtifactSHA256 = hashes[related.Artifact]
				related.AcquiredAt = acquired[related.Artifact]
			}
		}
	}
}
