package investigation

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
)

func TestIOSMVTBrowserDomainReviewPreservesPlausibleAndUnresolvedAlerts(t *testing.T) {
	for _, tc := range []struct {
		name, module, event string
		reviewed, excluded  int
	}{
		{"exact-host", "safari_history", `{"url":"https://Watch.Example./visited"}`, 1, 0},
		{"subdomain", "firefox_history", `{"url":"https://a.watch.example/visited"}`, 1, 0},
		{"different-host", "chrome_history", `{"url":"https://watch.example.invalid/visited","visit_id":17,"id":8,"timestamp":13253932800500000}`, 1, 1},
		{"indicator-in-path", "safari_history", `{"url":"https://other.example/watch.example","id":1,"visit_id":7,"isodate":"2021-03-09 00:00:00.500000"}`, 1, 1},
		{"matched-favicon", "chrome_favicon", `{"url":"https://other.example/page","icon_url":"https://watch.example/image"}`, 1, 0},
		{"matched-favicon-page", "firefox_favicon", `{"url":"https://other.example/image","history_url":"https://watch.example/page"}`, 1, 0},
		{"matched-session-entry", "safari_browser_state", `{"tab_url":"https://other.example/page","session_data":[{"entry_url":"https://watch.example/page"}]}`, 1, 0},
		{"ambiguous-alternate", "chrome_favicon", `{"url":"https://other.example/page","icon_url":"watch.example/image"}`, 0, 0},
		{"ambiguous-credentials", "safari_history", `{"url":"https://watch.example@other.example/page"}`, 0, 0},
		{"unreviewed-module", "manifest", `{"url":"https://other.example/page"}`, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alert := mvtAlert{Module: tc.module, Event: json.RawMessage(tc.event)}
			alert.Indicator.Type, alert.Indicator.Value = "domains", "watch.example"
			data, err := json.Marshal([]mvtAlert{alert})
			if err != nil {
				t.Fatal(err)
			}
			result := modules.MVTResponse{Executed: true, Mode: "IOS_BACKUP_IMPORT", Version: mvtBaseVersion,
				Outputs: map[string]string{"alerts.json": string(data)}, Findings: []model.Finding{{ID: "mvt-1"}}}
			sourceSHA256 := strings.Repeat("a", 64)
			if key, ok := iosBrowserProjectionDigest(tc.module, alert.Event); ok {
				original := modules.IOSBrowserOriginal{Status: "READ", Artifact: "original.bin", SHA256: sourceSHA256, Keys: []string{key}}
				if strings.HasPrefix(tc.module, "safari_") {
					result.SafariOriginals = &modules.IOSSafariOriginals{Sources: map[string]map[string]modules.IOSBrowserOriginal{
						tc.module: {original.Artifact: original},
					}}
				} else {
					result.BrowserOriginals = map[string]modules.IOSBrowserOriginal{tc.module: original}
				}
			}
			refs := map[string]mvtFindingSource{"mvt-1": {Artifact: "original.bin", SHA256: sourceSHA256,
				Output: model.FindingOutputReference{ResultFile: tc.module + ".json", AlertRow: 1, ResultRow: 1}}}
			findings, review := reviewIOSMVTBrowserDomains(result, refs)
			if review.Reviewed != tc.reviewed || len(review.Mismatches) != tc.excluded || len(findings) != 1-tc.excluded {
				t.Fatal(review, findings)
			}
			if findings, review = reviewIOSMVTBrowserDomains(result, nil); review.Reviewed != 0 || len(findings) != 1 {
				t.Fatal("an alert without an original row reference was altered")
			}
			result.Version = "unreviewed"
			if findings, review = reviewIOSMVTBrowserDomains(result, refs); review.Reviewed != 0 || len(findings) != 1 {
				t.Fatal("an unreviewed engine version changed findings")
			}
		})
	}
}

func TestIOSMVTDomainMismatchRequiresTheOriginalBrowserProjection(t *testing.T) {
	const event = `{"url":"https://other.example/p","icon_url":"https://watch.example.invalid/icon"}`
	const alert = `[{"module":"chrome_favicon","event":` + event + `,"matched_indicator":{"type":"domains","value":"watch.example"}}]`
	key, valid := iosBrowserProjectionDigest("chrome_favicon", json.RawMessage(event))
	if !valid {
		t.Fatal("invalid test projection")
	}
	sourceSHA256 := strings.Repeat("a", 64)
	ref := mvtFindingSource{Artifact: "original.bin", SHA256: sourceSHA256,
		Output: model.FindingOutputReference{ResultFile: "chrome_favicon.json", AlertRow: 1, ResultRow: 1}}
	for _, tc := range []struct {
		name, status, artifact, digest string
		keys                           []string
		exclude                        bool
	}{
		{"both URLs agree", "READ", ref.Artifact, ref.SHA256, []string{key}, true},
		{"original projection unavailable", "", "", "", nil, false},
		{"missing original row", "READ", ref.Artifact, ref.SHA256, []string{strings.Repeat("b", 64)}, false},
		{"different original file", "READ", "other.bin", ref.SHA256, []string{key}, false},
		{"different original digest", "READ", ref.Artifact, strings.Repeat("c", 64), []string{key}, false},
		{"WAL candidate", "SIDECAR_PRESENT", ref.Artifact, ref.SHA256, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := modules.MVTResponse{Executed: true, Mode: "IOS_BACKUP_IMPORT", Version: mvtBaseVersion,
				Outputs: map[string]string{"alerts.json": alert}, Findings: []model.Finding{{ID: "mvt-1"}},
				BrowserOriginals: map[string]modules.IOSBrowserOriginal{"chrome_favicon": {
					Status: tc.status, Artifact: tc.artifact, SHA256: tc.digest, Keys: tc.keys,
				}}}
			findings, review := reviewIOSMVTBrowserDomains(result, map[string]mvtFindingSource{"mvt-1": ref})
			if review.Reviewed != 1 {
				t.Fatalf("candidate alert was not accounted for: %+v", review)
			}
			if tc.exclude {
				if len(findings) != 0 || len(review.Mismatches) != 1 || review.Mismatches[0].OriginalKey != key || len(review.Unconfirmed) != 0 {
					t.Fatalf("incorrect exclusion: %+v", review)
				}
			} else if len(findings) != 1 || len(review.Mismatches) != 0 || len(review.Unconfirmed) != 1 {
				t.Fatalf("unsupported exclusion: %+v", review)
			}
		})
	}
}

func TestIOSSafariDomainReviewBindsAllSessionAddressesToTheOriginalDatabase(t *testing.T) {
	const row = `{"tab_url":"https://other.example/","last_viewed_timestamp":"2021-03-09 00:01:00.500000","session_data":[{"entry_url":"https://watch.example.invalid/first"},{"entry_url":"https://other.example/second"}]}`
	key, valid := iosBrowserProjectionDigest("safari_browser_state", json.RawMessage(row))
	if !valid {
		t.Fatal("missing original Safari tab digest")
	}
	for _, tt := range []struct {
		name, event, artifact string
		excluded              bool
	}{
		{"exact", row, "source.bin", true},
		{"changed session address", strings.Replace(row, "invalid/first", "invalid/different", 1), "source.bin", false},
		{"same data from another Safari database", row, "other.bin", false},
		{"changed tab time", strings.Replace(row, "00:01:00.5", "00:01:01.5", 1), "source.bin", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sha := strings.Repeat("a", 64)
			alert := `[{"module":"safari_browser_state","event":` + tt.event + `,"matched_indicator":{"type":"domains","value":"watch.example"}}]`
			result := modules.MVTResponse{Executed: true, Mode: "IOS_BACKUP_IMPORT", Version: mvtBaseVersion,
				Outputs: map[string]string{"alerts.json": alert}, Findings: []model.Finding{{ID: "mvt-1"}},
				SafariOriginals: &modules.IOSSafariOriginals{Sources: map[string]map[string]modules.IOSBrowserOriginal{
					"safari_browser_state": {"source.bin": {Status: "READ", Artifact: "source.bin", SHA256: sha, Keys: []string{key}}},
				}}}
			refs := map[string]mvtFindingSource{"mvt-1": {Artifact: tt.artifact, SHA256: sha,
				Output: model.FindingOutputReference{ResultFile: safariStateResult, AlertRow: 1, ResultRow: 1}}}
			findings, review := reviewIOSMVTBrowserDomains(result, refs)
			if tt.excluded {
				if len(findings) != 0 || len(review.Mismatches) != 1 || review.Mismatches[0].OriginalKey != key {
					t.Fatalf("verified original did not support the exclusion: %+v", review)
				}
			} else if len(findings) != 1 || len(review.Mismatches) != 0 || len(review.Unconfirmed) != 1 {
				t.Fatalf("unverified original suppressed a finding: %+v", review)
			}
		})
	}
}
