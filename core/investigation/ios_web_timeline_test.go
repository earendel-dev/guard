package investigation

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/modules"
)

func iosSafariInputs() (acquisition.Import, *modules.IOSBackupSummary) {
	capture := acquisition.Import{Complete: true, Format: acquisition.FormatIOSBackup, Files: []acquisition.ImportedFile{{
		Artifact: "manifest", Path: "backup/Manifest.db", Status: "PRESERVED",
	}}}
	summary := &modules.IOSBackupSummary{ManifestAssessed: true, ControlArtifacts: map[string]string{"Manifest.db": "manifest"}}
	for _, fixture := range []struct{ id, artifact, logical string }{
		{"a", "visits", "Library/Safari/History.db"},
		{"b", "tabs", "Library/Safari/BrowserState.db"},
		{"c", "separate-profile", "Library/Safari/Profiles/Other/BrowserState.db"},
	} {
		id := strings.Repeat(fixture.id, 40)
		summary.ManifestRecords = append(summary.ManifestRecords, modules.IOSBackupRecord{FileID: id, Domain: "HomeDomain", RelativePath: fixture.logical,
			Status: "PRESENT", Artifact: fixture.artifact})
		capture.Files = append(capture.Files, acquisition.ImportedFile{Artifact: fixture.artifact, Path: "backup/" + id[:2] + "/" + id,
			SHA256: strings.Repeat(fixture.id, 64), Status: "PRESERVED"})
	}
	return capture, summary
}

func safariJSON(t *testing.T, rows []safariRecord) string {
	t.Helper()
	data, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestIOSSafariTimelineRetainsUniquePairsAndCoverage(t *testing.T) {
	const address = "https://example.invalid/path?secret=fixture#fragment"
	const base = "2025-11-03 04:45:00.001200"
	const within = "2025-11-03 04:47:00.001200"
	capture, manifest := iosSafariInputs()
	visit := safariRecord{URL: address, HistoryPath: "aa/" + strings.Repeat("a", 40), VisitID: 9, HistoryTime: base}
	tab := safariRecord{TabURL: address, StatePath: "bb/" + strings.Repeat("b", 40), LastViewedTime: within}
	for name, tc := range map[string]struct {
		history, state                            []safariRecord
		matched, unmatched, unassessed, ambiguous int
		unusable                                  int
	}{
		"inclusive endpoint and exact sources": {[]safariRecord{visit}, []safariRecord{tab}, 1, 0, 0, 0, 0},
		"multiple visits":                      {[]safariRecord{visit, visit}, []safariRecord{tab}, 0, 0, 0, 1, 0},
		"multiple tabs":                        {[]safariRecord{visit}, []safariRecord{tab, tab}, 0, 0, 0, 2, 0},
		"no history output":                    {nil, []safariRecord{tab}, 0, 0, 1, 0, 0},
		"different Safari profile":             {[]safariRecord{visit}, []safariRecord{{TabURL: address, StatePath: "cc/" + strings.Repeat("c", 40), LastViewedTime: within}}, 0, 1, 0, 0, 0},
		"different URL on same host":           {[]safariRecord{visit}, []safariRecord{{TabURL: "https://example.invalid/elsewhere", StatePath: tab.StatePath, LastViewedTime: within}}, 0, 1, 0, 0, 0},
		"one microsecond outside window":       {[]safariRecord{visit}, []safariRecord{{TabURL: address, StatePath: tab.StatePath, LastViewedTime: "2025-11-03 04:47:00.001201"}}, 0, 1, 0, 0, 0},
		"unbound source":                       {[]safariRecord{visit}, []safariRecord{{TabURL: address, StatePath: "../" + tab.StatePath, LastViewedTime: within}}, 0, 0, 0, 0, 1},
		"no timestamp":                         {[]safariRecord{visit}, []safariRecord{{TabURL: address, StatePath: tab.StatePath}}, 0, 0, 0, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			outputs := map[string]string{safariStateResult: safariJSON(t, tc.state)}
			if tc.history != nil {
				outputs[safariHistoryResult] = safariJSON(t, tc.history)
			}
			result := buildIOSWebTimeline(capture, modules.MVTResponse{Backup: manifest, Outputs: outputs}, nil)
			if result.Matched != tc.matched || result.Unmatched != tc.unmatched || result.Unassessed != tc.unassessed ||
				result.Ambiguous != tc.ambiguous || result.State.Unusable != tc.unusable {
				t.Fatalf("unexpected coverage %+v", result)
			}
			if tc.matched == 0 {
				return
			}
			body, err := json.Marshal(result)
			if err != nil || strings.Contains(string(body), "secret=fixture") {
				t.Fatalf("extra URL data in timeline: %s (%v)", body, err)
			}
			link := result.Links[0]
			if link.State.Time.Sub(link.History.Time) != 120*time.Second || link.History.VisitID != "9" || link.History.Row != 1 ||
				link.State.Artifact != "tabs" || result.Sources["tabs"].Path != "backup/"+tab.StatePath {
				t.Fatalf("mismatched timeline provenance: %+v", result)
			}
		})
	}
}

func TestIOSSafariTimelineReportsUnstoredLinks(t *testing.T) {
	capture, manifest := iosSafariInputs()
	var visits, tabs []safariRecord
	for i := 1; i <= 513; i++ {
		address := fmt.Sprintf("https://example.invalid/item/%d", i)
		visits = append(visits, safariRecord{URL: address, HistoryPath: "aa/" + strings.Repeat("a", 40), VisitID: int64(i), HistoryTime: "2025-11-03 04:45:00.000000"})
		tabs = append(tabs, safariRecord{TabURL: address, StatePath: "bb/" + strings.Repeat("b", 40), LastViewedTime: "2025-11-03 04:45:01.000000"})
	}
	view := buildIOSWebTimeline(capture, modules.MVTResponse{Backup: manifest, Outputs: map[string]string{
		safariHistoryResult: safariJSON(t, visits), safariStateResult: safariJSON(t, tabs),
	}}, nil)
	if view.Matched != 513 || len(view.Links) != 512 || view.Omitted != 1 || view.Links[511].State.Row != 512 {
		t.Fatal("timeline lost coverage or ordering beyond its row limit")
	}
}

func TestIOSSafariTimelineWithholdsProfilesWithUnverifiedOriginals(t *testing.T) {
	capture, manifest := iosSafariInputs()
	historyLocation, stateLocation := "aa/"+strings.Repeat("a", 40), "bb/"+strings.Repeat("b", 40)
	const visitRow = `{"id":1,"visit_id":7,"url":"https://fixture.invalid/page","isodate":"2021-03-09 00:00:00.500000","safari_history_db":"HISTORY"}`
	const tabRow = `{"tab_url":"https://fixture.invalid/page","last_viewed_timestamp":"2021-03-09 00:01:00.500000","session_data":[],"safari_browser_state_db":"STATE"}`
	visit := strings.Replace(visitRow, "HISTORY", historyLocation, 1)
	tab := strings.Replace(tabRow, "STATE", stateLocation, 1)
	visitKey, visitOK := iosBrowserProjectionDigest("safari_history", json.RawMessage(visit))
	tabKey, tabOK := iosBrowserProjectionDigest("safari_browser_state", json.RawMessage(tab))
	if !visitOK || !tabOK {
		t.Fatal("invalid fixture projection")
	}
	for _, tc := range []struct {
		name, engineHistory, engineTab, historyStatus string
		linked                                        bool
	}{
		{"agreement in the same profile", visit, tab, "READ", true},
		{"different visit time, same count", strings.Replace(visit, "00:00:00.5", "00:00:03.5", 1), tab, "READ", false},
		{"unverified history", visit, tab, "SIDECAR_PRESENT", false},
		{"different session address", visit, strings.Replace(tab, "[]", `[{"entry_url":"https://session.invalid/other"}]`, 1), "READ", false},
		{"unassigned alternative visit", visit + "," + strings.Replace(visit, historyLocation, "missing", 1), tab, "READ", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := modules.MVTResponse{Backup: manifest, Version: mvtBaseVersion,
				Outputs: map[string]string{safariHistoryResult: "[" + tc.engineHistory + "]", safariStateResult: "[" + tc.engineTab + "]"},
				SafariOriginals: &modules.IOSSafariOriginals{Sources: map[string]map[string]modules.IOSBrowserOriginal{
					"safari_history":       {"visits": {Artifact: "visits", SHA256: strings.Repeat("a", 64), Status: tc.historyStatus, Keys: []string{visitKey}}},
					"safari_browser_state": {"tabs": {Artifact: "tabs", SHA256: strings.Repeat("b", 64), Status: "READ", Keys: []string{tabKey}}},
				}}}
			comparison := reconcileIOSSafariOriginals(capture, response)
			view := buildIOSWebTimeline(capture, response, &comparison)
			if view.Schema != 2 || (view.VerifiedProfiles == 1 && view.Matched == 1 && len(view.Links) == 1) != tc.linked ||
				!tc.linked && (len(view.Links) != 0 || view.Unassessed != 1 || view.Unmatched != 0) {
				t.Fatalf("contradictory source affected timeline attribution: %+v", view)
			}
		})
	}
}
