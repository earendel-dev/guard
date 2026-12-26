package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/reporting"
	"github.com/earendel-dev/guard/core/vault"
)

func TestFindingFloodFinalizesWithCompleteEngineRecords(t *testing.T) {
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	v, err := vault.New(filepath.Join(root, "cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(v.Put("source.bin", []byte("Inert source")))
	r := &model.Report{Schema: 1, CaseID: v.ID, Host: map[string]any{"trust": "TRUSTED"}, Checks: []model.Check{{Status: "COMPLETED"}}, Findings: []model.Finding{}}
	hashes := map[string]string{}
	totalOriginalBytes := 0
	for batch := 0; batch < 20; batch++ {
		name := fmt.Sprintf("engine.%02d.json", batch)
		findings := make([]model.Finding, 2000)
		for i := range findings {
			findings[i] = model.Finding{ID: fmt.Sprintf("b%d-%d", batch, i), Severity: "MEDIUM", Title: "Inert observation", Detail: strings.Repeat("x", 1024), Artifact: "source.bin"}
		}
		raw, err := json.Marshal(map[string]any{"findings": findings})
		must(err)
		totalOriginalBytes += len(raw)
		hashes[name] = fmt.Sprintf("%x", sha256.Sum256(raw))
		must(v.Put(name, raw))
		appendAssessedFindings(r, findings, model.FindingAssessment{Classification: model.UncorroboratedAnomaly, AnalysisArtifact: name, Tool: "inert fixture"})
	}
	if totalOriginalBytes <= 32<<20 || len(r.Findings) > model.MaxSummaryFindings || r.FindingCoverage.Observed != 40000 || r.FindingCoverage.Omitted == 0 {
		t.Fatal("fixture did not exercise formerly oversized report", totalOriginalBytes)
	}
	bindFindingEvidence(r, v.Entries)
	if r.FindingCoverage.SourceIntegrity != "COMPLETED" {
		t.Fatal("full analysis records lost their verified links")
	}
	r.Finalize()
	if r.Conclusion != "INCONCLUSIVE" {
		t.Fatal("omissions were promoted to complete coverage")
	}
	must(reporting.WriteCase(v, r))
	_, err = v.Finalize()
	must(err)
	_, err = vault.Verify(v.Root)
	must(err)
	opened, err := vault.Open(v.Root, filepath.Join(keys, v.ID+".key"))
	must(err)
	for name, expected := range hashes {
		raw, err := opened.ReadVerified(name)
		must(err)
		if fmt.Sprintf("%x", sha256.Sum256(raw)) != expected || r.FindingCoverage.Sources[name].SHA256 != expected {
			t.Fatal("complete engine result changed", name)
		}
		var saved struct {
			Findings []model.Finding `json:"findings"`
		}
		must(json.Unmarshal(raw, &saved))
		if len(saved.Findings) != 2000 {
			t.Fatal("engine records were sampled", name)
		}
	}
	raw, err := opened.ReadVerified("report.json")
	must(err)
	if len(raw) > model.MaxSummaryFindingBytes+1<<20 {
		t.Fatal("summary grew beyond reviewed report headroom")
	}
	var saved model.Report
	must(json.Unmarshal(raw, &saved))
	if saved.FindingCoverage.Observed != 40000 || saved.FindingCoverage.Omitted != r.FindingCoverage.Omitted {
		t.Fatal("coverage lost during signed save")
	}
	must(vault.Export(v.Root, filepath.Join(root, "complete-case.zip")))
	retained := make([]vault.Entry, 0, len(v.Entries))
	for _, entry := range v.Entries {
		if entry.Name != "engine.19.json" {
			retained = append(retained, entry)
		}
	}
	bindFindingEvidence(r, retained)
	if r.FindingCoverage.SourceIntegrity != "INCOMPLETE" || r.FindingCoverage.Sources["engine.19.json"].SHA256 != "" {
		t.Fatal("an omitted source escaped integrity accounting")
	}
}
