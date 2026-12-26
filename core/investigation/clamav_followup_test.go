package investigation

import (
	"testing"

	"github.com/earendel-dev/guard/core/model"
)

func TestClamAVFollowupScope(t *testing.T) {
	for _, tc := range []struct{ artifact, id, mode string }{
		{"apk.inventory.json", "apk-acquisition", "FILES"},
		{scanCheckpoint, "native-retry-source", "SUPPLEMENT"},
		{"ios.import.json", "ios-backup-import", "COPY"},
		{"ios-filesystem.import.json", "ios-filesystem-import", "COPY"},
		{"androidqf.import.json", "androidqf-import", "COPY"},
		{"samsung.import.json", "samsung-backup-import", "COPY"},
		{"unknown", "other", ""},
	} {
		r := &model.Report{CaseID: "fixture", Acquisition: &model.Acquisition{Saved: &model.SavedInput{}}, Checks: []model.Check{
			{ID: tc.id, Artifact: tc.artifact, Status: "COMPLETED"},
			{ID: "clamav", Tool: "clamav", Status: "PARTIAL", ClamAVTiming: "STANDARD", Scanner: &model.ScannerCoverage{Limited: 1, Eligible: 1}},
			{ID: "apk-large-clamav", Tool: "clamav", Status: "PARTIAL", ClamAVTiming: "STANDARD", Scanner: &model.ScannerCoverage{Limited: 2, Eligible: 5, Completed: 3}},
			{ID: "yara", Tool: "yara", Status: "PARTIAL", Scanner: &model.ScannerCoverage{Limited: 9}},
		}}
		if got := clamAVFollowup(r); got.Mode != tc.mode || tc.mode != "" && got.Limited != 3 {
			t.Fatal(tc, got)
		}
		r.Checks[2].ClamAVTiming = "EXTENDED"
		if clamAVFollowup(r).Mode != "" {
			t.Fatal("extended run prompted again")
		}
		r.Checks = r.Checks[:2]
		r.Checks[1].Scanner.Limited = 0
		if clamAVFollowup(r).Mode != "" {
			t.Fatal("no limited outcomes")
		}
		r.Checks[1].Scanner.Limited = 1
		r.Checks[1].ClamAVTiming = "RETRY"
		r.Checks = append(r.Checks, model.Check{ID: "runtime-file-integrity", Status: "FAILED"})
		if clamAVFollowup(r).Mode != "" {
			t.Fatal("untrusted case")
		}
	}
}
