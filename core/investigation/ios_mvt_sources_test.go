package investigation

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
)

func TestIOSMVTSourceRequiresUnambiguousRecordAndPreservedBlob(t *testing.T) {
	const id = "0d609c54856a9bb2d56729df1d68f2958a88426b"
	const blob = "ios-2.bin"
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const record = `{"process":"inert","record_id":4,"first_isodate":"2021-03-18 00:00:01.500000"}`
	const alerts = `[{"module":"datausage","message":"inert match","event":{"record_id":4,"first_isodate":"2021-03-18 00:00:01.500000","process":"inert"}}]`
	for _, tc := range []struct {
		name   string
		change func(*acquisition.Import, *modules.MVTResponse)
	}{
		{name: "verified"},
		{name: "repeated event", change: func(_ *acquisition.Import, r *modules.MVTResponse) {
			r.Outputs["datausage.json"] = "[" + record + "," + record + "]"
		}},
		{name: "similar row from a different event", change: func(_ *acquisition.Import, r *modules.MVTResponse) {
			r.Outputs["datausage.json"] = "[" + strings.Replace(record, ":4,", ":5,", 1) + "]"
		}},
		{name: "wrong backup domain", change: func(_ *acquisition.Import, r *modules.MVTResponse) {
			r.Backup.ManifestRecords[0].Domain = "HomeDomain"
		}},
		{name: "wrong original location", change: func(c *acquisition.Import, _ *modules.MVTResponse) {
			c.Files[1].Path = "another-backup/0d/" + id
		}},
		{name: "missing original", change: func(c *acquisition.Import, _ *modules.MVTResponse) {
			c.Files = c.Files[:1]
		}},
		{name: "wrong finding", change: func(_ *acquisition.Import, r *modules.MVTResponse) {
			r.Findings[0].Detail = "different alert"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capture := acquisition.Import{Format: acquisition.FormatIOSBackup, Complete: true, Files: []acquisition.ImportedFile{
				{Path: "backup/Manifest.db", Status: "PRESERVED", Artifact: "ios-1.bin"},
				{Path: "backup/0d/" + id, Status: "PRESERVED", Artifact: blob, SHA256: digest},
			}}
			result := modules.MVTResponse{Executed: true, Mode: "IOS_BACKUP_IMPORT", Backup: &modules.IOSBackupSummary{
				ManifestAssessed: true, ControlArtifacts: map[string]string{"Manifest.db": "ios-1.bin"},
				ManifestRecords: []modules.IOSBackupRecord{{FileID: id, Status: "PRESENT", Artifact: blob, Domain: "WirelessDomain",
					RelativePath: "Library/Databases/DataUsage.sqlite"}},
			},
				Outputs:  map[string]string{"alerts.json": alerts, "datausage.json": `[{},` + record + `]`},
				Findings: []model.Finding{{ID: "mvt-1", Detail: "inert match", Artifact: "ios.import.json"}},
			}
			if tc.change != nil {
				tc.change(&capture, &result)
			}
			refs, scoped := iosMVTFindingSources(capture, result)
			if scoped != 1 {
				t.Fatalf("incorrect scope: %d", scoped)
			}
			ref, ok := refs["mvt-1"]
			if tc.change != nil {
				if len(refs) != 0 {
					t.Fatalf("unexpected source reference: %+v", refs)
				}
				return
			}
			at := time.Date(2021, 3, 18, 0, 0, 1, 500000000, time.UTC)
			if !ok || ref.Artifact != blob || ref.SHA256 != digest || ref.Output.ResultFile != "datausage.json" ||
				ref.Output.ResultRow != 2 || ref.Output.AlertRow != 1 || ref.Output.ReportedAt == nil || !ref.Output.ReportedAt.Equal(at) {
				t.Fatalf("incorrect source reference: %+v", ref)
			}
		})
	}
}

func TestIOSMVTAlertDetailMatchesPythonCharacterLimit(t *testing.T) {
	message := strings.Repeat("\u044b", 2048)
	if mvtFindingDetail(message+"x") != message || mvtFindingDetail(message[:3000]) != message[:3000] {
		t.Fatal("finding detail truncates bytes instead of characters")
	}
}

func TestIOSMVTAlertSourceBindsSafariPathsAndManifestRows(t *testing.T) {
	blobs := map[string]iosBackupBlob{
		"aa/history": {artifact: "profileA", source: iosWebSource{ManifestPath: "Library/Safari/Profiles/profileA/History.db"}},
		"bb/history": {artifact: "profileB", source: iosWebSource{ManifestPath: "Library/Safari/Profiles/profileB/History.db"}},
		"aa/state":   {artifact: "stateA", source: iosWebSource{ManifestPath: "Library/Safari/Profiles/profileA/BrowserState.db"}},
		"other":      {artifact: "wrong", source: iosWebSource{ManifestPath: "Library/Other/History.db"}},
	}
	manifest := iosBackupBlob{artifact: "manifest"}
	rows := map[string]modules.IOSBackupRecord{
		"one": {FileID: "one", Domain: "HomeDomain", RelativePath: "Library/test.dat", Flags: 1, Status: "MISSING"},
	}
	for _, test := range []struct{ module, event, want string }{
		{"safari_history", `{"safari_history_db":"bb/history"}`, "profileB"},
		{"safari_history", `{"safari_history_db":"aa/history"}`, "profileA"},
		{"safari_history", `{"safari_history_db":"aa/state"}`, ""},
		{"safari_history", `{"safari_history_db":"other"}`, ""},
		{"safari_browser_state", `{"safari_browser_state_db":"aa/state"}`, "stateA"},
		{"safari_browser_state", `{"safari_browser_state_db":"unknown/location"}`, ""},
		{"manifest", `{"file_id":"one","domain":"HomeDomain","relative_path":"Library/test.dat","flags":1,"missing":true}`, "manifest"},
		{"manifest", `{"file_id":"one","domain":"HomeDomain","relative_path":"Library/test.dat","flags":1}`, ""},
		{"manifest", `{"file_id":"one","domain":"AppDomain","relative_path":"Library/test.dat","flags":1}`, ""},
		{"manifest", `{"file_id":"two","domain":"HomeDomain","relative_path":"Library/test.dat","flags":1}`, ""},
	} {
		got, _, known := iosMVTAlertSource(test.module, json.RawMessage(test.event), blobs, manifest, rows)
		if !known || got.artifact != test.want {
			t.Fatalf("unexpected source %q for %s %s, wanted %q", got.artifact, test.module, test.event, test.want)
		}
	}
}
