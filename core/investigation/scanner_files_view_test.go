package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

func TestScannerFilesOpensOnlyVerifiedSelectedResults(t *testing.T) {
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	v, err := vault.New(filepath.Join(root, "cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string, raw []byte) string {
		t.Helper()
		if err := v.Put(name, raw); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	putJSON := func(name string, value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return put(name, raw)
	}
	previous, _ := logCase(t, false)
	audit, err := previous.ReadVerified("audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	put("audit.jsonl", audit)
	const original = "qf.0000.bin"
	const index = "androidqf.clamav.json"
	inputHash := put(original, []byte("inert bytes"))
	outputHash := put("qf.clamav.0000.json", []byte(`{"status":"COMPLETED"}`))
	indexHash := putJSON(index, []importedScan{{Artifact: original, ArtifactSHA256: inputHash,
		Status: "COMPLETED", Result: "qf.clamav.0000.json", ResultSHA256: outputHash}})
	putJSON("androidqf.import.json", acquisition.Import{Files: []acquisition.ImportedFile{
		{Artifact: original, Path: "apps/base.apk", SHA256: inputHash},
	}})
	putJSON("report.json", model.Report{Schema: 1, CaseID: v.ID, Device: map[string]string{}, Host: map[string]any{},
		Checks: []model.Check{{ID: "clamav", Status: "COMPLETED", Artifact: index, ArtifactSHA256: indexHash,
			Scanner: &model.ScannerCoverage{Eligible: 1, Completed: 1}}}, Findings: []model.Finding{}})
	if _, err := v.Finalize(); err != nil {
		t.Fatal(err)
	}
	service := New(Config{})
	if _, err := service.OpenSavedCase(t.Context(), v.Root, filepath.Join(keys, v.ID+".key")); err != nil {
		t.Fatal(err)
	}
	view, err := service.ScannerFiles(t.Context(), v.ID, "clamav", index)
	if err != nil || view == nil || view.SHA256 != indexHash || len(view.Files) != 1 || view.Files[0].Path != "apps/base.apk" ||
		view.Files[0].SHA256 != inputHash || view.Files[0].Status != "COMPLETED" {
		t.Fatalf("scanner file result was not tied to the selected report: %+v, %v", view, err)
	}
	if other, err := service.ScannerFiles(t.Context(), "other-case", "clamav", index); err == nil || other != nil {
		t.Fatal("unselected case opened")
	}
	if other, err := service.ScannerFiles(t.Context(), v.ID, "clamav", "audit.jsonl"); err == nil || other != nil {
		t.Fatal("arbitrary signed evidence opened through scanner results")
	}
	if err := os.WriteFile(filepath.Join(v.Root, index+".sealed"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if other, err := service.ScannerFiles(t.Context(), v.ID, "clamav", index); err == nil || other != nil {
		t.Fatal("changed scanner result was accepted")
	}
}

func TestScannerFileLimitAttribution(t *testing.T) {
	const deadline = "Heuristics.Limits.Exceeded.MaxScanTime"
	var row importedScan
	for _, tc := range []struct {
		kind, status string
		bytecode     bool
		matches      []string
		code         string
	}{
		{"clamav", "PARTIAL", true, nil, "CLAMAV_BYTECODE_TIMEOUT"},
		{"clamav", "PARTIAL", false, []string{"Known.Test", deadline}, "CLAMAV_SCAN_TIMEOUT"},
		{"clamav", "PARTIAL", true, []string{deadline}, "CLAMAV_MULTIPLE_LIMITS"},
		{"clamav", "PARTIAL", false, []string{"Heuristics.Limits.Exceeded.MaxFileSize"}, "CLAMAV_SCAN_LIMIT"},
		{"yara", "PARTIAL", false, []string{deadline}, ""},
		{"clamav", "PARTIAL", false, []string{"Known.Test"}, ""},
		{"clamav", "NOT_RUN", true, nil, ""},
		{"clamav", "COMPLETED", false, nil, ""},
	} {
		row.recordOutcome(engines.ArtifactScan{Status: tc.status, Matches: tc.matches, BytecodeTimeout: tc.bytecode}, "batch", tc.kind)
		if row.Status != tc.status || row.ReasonCode != tc.code || row.Reason == "" || (tc.code != "" && row.Reason == "batch") {
			t.Fatalf("outcome %+v for %+v", row, tc)
		}
	}
}
