package investigation

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/modules"
)

func TestIOSMVTBrowserCoverageDistinguishesMissingSourceAndOutput(t *testing.T) {
	const id = "faf971ce92c3ac508c018dce1bef2a8b8e9838f1"
	const source = "ios-2.bin"
	digest := strings.Repeat("a", 64)
	capture := acquisition.Import{Format: acquisition.FormatIOSBackup, Complete: true, Files: []acquisition.ImportedFile{
		{Path: "Manifest.db", Artifact: "ios-1.bin", Status: "PRESERVED"},
		{Path: "fa/" + id, Artifact: source, Status: "PRESERVED", SHA256: digest},
	}}
	result := modules.MVTResponse{
		Backup: &modules.IOSBackupSummary{ManifestAssessed: true,
			ControlArtifacts: map[string]string{"Manifest.db": "ios-1.bin"},
			ManifestRecords: []modules.IOSBackupRecord{{FileID: id, Artifact: source, Status: "PRESENT", Domain: "AppDomain-com.google.chrome.ios",
				RelativePath: "Library/Application Support/Google/Chrome/Default/History"}},
		},
		Outputs: map[string]string{"firefox_favicon.json": `[{"id":1}]`},
	}
	coverage := iosMVTBrowserRecords(capture, result)
	want := []string{"NO_MODULE_OUTPUT", "SOURCE_UNAVAILABLE", "SOURCE_UNAVAILABLE", "SOURCE_UNVERIFIED"}
	for i, row := range coverage {
		if row.Status != want[i] || row.Rows != nil {
			t.Fatalf("wrong coverage for %s: %+v", row.Output, row)
		}
	}
	if coverage[0].Artifact != source || coverage[0].SHA256 != digest {
		t.Fatal("preserved Chrome source missing from coverage")
	}
	for _, raw := range []string{`null`, `[null]`, `{"id":1}`, `[{}]`} {
		result.Outputs["chrome_history.json"] = raw
		row := iosMVTBrowserRecords(capture, result)[0]
		if row.Status != "INVALID_OUTPUT" || row.Rows != nil {
			t.Fatalf("malformed output was counted: %+v", row)
		}
	}
	result.Outputs["chrome_history.json"] = `[]`
	row := iosMVTBrowserRecords(capture, result)[0]
	if row.Status != "EXTRACTED" || row.Rows == nil || *row.Rows != 0 {
		t.Fatalf("an explicit empty output was not counted: %+v", row)
	}
}

func TestIOSMVTBrowserComparisonRejectsEqualCountReplacement(t *testing.T) {
	const originalKey = "5b28a412151710a3dd8197181029670ddc1e08e02011fc00b452e66f060efe37"
	const row = `{"url":"https://fixture.invalid/\u00e9?q=1\u0026k=2","id":7,"isodate":"2026-01-01"}`
	for _, tt := range []struct {
		name, output string
		want         iosBrowserComparison
	}{
		{"full address", row, iosBrowserComparison{OriginalRows: 1, Matched: 1}},
		{"changed address with same row count", strings.Replace(row, "k=2", "k=3", 1), iosBrowserComparison{OriginalRows: 1, Missing: 1, Unexpected: 1}},
		{"changed visit identity with same row count", strings.Replace(row, `"id":7`, `"id":8`, 1), iosBrowserComparison{OriginalRows: 1, Missing: 1, Unexpected: 1}},
		{"ambiguous URL", strings.Replace(row, `"id":7`, `"id":7,"URL":"https://other.invalid"`, 1), iosBrowserComparison{OriginalRows: 1, Missing: 1, Invalid: 1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			comparison := compareIOSBrowserRows("firefox_history", []string{originalKey}, []json.RawMessage{json.RawMessage(tt.output)})
			if comparison != tt.want {
				t.Fatalf("wrong comparison: %+v", comparison)
			}
		})
	}
	duplicate := compareIOSBrowserRows("firefox_history", []string{originalKey, originalKey}, []json.RawMessage{json.RawMessage(row)})
	if duplicate != (iosBrowserComparison{OriginalRows: 2, Matched: 1, Missing: 1}) {
		t.Fatalf("duplicate original row was silently collapsed: %+v", duplicate)
	}
}
