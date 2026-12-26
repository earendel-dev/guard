//go:build linux && amd64

package investigation

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func TestActualMVTIntrusionPreservationCoverageReplay(t *testing.T) {
	runtimeArchive := os.Getenv("GUARD_TEST_MVT_RUNTIME")
	mvtVersion := os.Getenv("GUARD_TEST_MVT_VERSION")
	if mvtVersion == "" {
		mvtVersion = mvtNextVersion
	}
	if runtimeArchive == "" {
		if os.Getenv("GUARD_REQUIRE_INTRUSION") == "1" {
			t.Fatal("required MVT runtime missing")
		}
		t.Skip("optional pinned MVT runtime required")
	}
	hash := func(path string) string {
		value, err := integrity.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	for _, variant := range []string{"positive", "negative", "domain-match", "domain-lookalike", "expired-source", "app-only-indicators", "malformed", "duplicate-key", "invalid-utf8", "unknown-only", "nested-zip", "invalid-time", "invalid-ioc-field", "wrong-version"} {
		t.Run(variant, func(t *testing.T) {
			root := t.TempDir()
			pkg := "com.example"
			if variant == "negative" || variant == "domain-match" || variant == "domain-lookalike" || variant == "expired-source" {
				pkg = "org.guard.syntheticbenign"
			}
			hostname := "example.com"
			if variant == "domain-match" || variant == "expired-source" {
				hostname = "spyware.example"
			} else if variant == "domain-lookalike" {
				hostname = "spyware.example.invalid"
			}
			dns := `{"dns_event":{"event_time":1746979200000,"hostname":"` + hostname + `","ip_addresses":["192.0.2.34"],"package_name":"` + pkg + `"}}` + "\n"
			conn := `{"connect_event":{"event_time":1746979201000,"ip_address":"192.0.2.34","port":443,"package_name":"` + pkg + `"}}` + "\n"
			sec := `{"security_event":{"event_id":1,"event_time":1746979202000000000,"app_process_start":{"process":"` + pkg + `","uid":10000,"pid":1234}}}` + "\n"
			text := dns + sec + "\n" + `{"future_event":{"event_time":1746979203000,"value":"retained but unassessed"}}` + "\n"
			switch variant {
			case "malformed":
				text += "{broken\n"
			case "duplicate-key":
				text += `{"dns_event":{},"dns_event":{}}` + "\n"
			case "invalid-utf8":
				text += string([]byte{0xff})
			case "unknown-only":
				text = `{"future_event":{"value":1}}` + "\n"
			case "invalid-time":
				text += `{"dns_event":{"event_time":"bad"}}` + "\n"
			case "invalid-ioc-field":
				text += `{"dns_event":{"event_time":1746979209000,"package_name":123}}` + "\n"
			}
			files := map[string][]byte{"logs/events.txt": []byte(text), "overlap.TXT": []byte(dns + conn), "evidence.py": []byte(`raise RuntimeError("EVIDENCE_MUST_NEVER_EXECUTE")`)}
			if variant == "unknown-only" {
				delete(files, "overlap.TXT")
			}
			if variant == "nested-zip" {
				files["inner.zip"] = []byte("must not expand")
			}
			var buffer bytes.Buffer
			writer := zip.NewWriter(&buffer)
			for name, data := range files {
				entry, err := writer.Create(name)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = entry.Write(data); err != nil {
					t.Fatal(err)
				}
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			original := append([]byte(nil), buffer.Bytes()...)
			source := filepath.Join(root, "intrusion.zip")
			if err := os.WriteFile(source, original, 0600); err != nil {
				t.Fatal(err)
			}
			python, _ := filepath.EvalSymlinks("/usr/bin/python3")
			script, _ := filepath.Abs("../../modules/mvt_offline/analyze.py")
			updated := time.Now().UTC()
			if variant == "domain-match" {
				updated = updated.Add(-25 * time.Hour)
			} else if variant == "expired-source" {
				updated = updated.Add(-49 * time.Hour)
			}
			const appIOC = `{"type":"indicator","spec_version":"2.1","id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c42","created":"2026-11-27T00:00:00Z","modified":"2026-11-27T00:00:00Z","valid_from":"2026-11-27T00:00:00Z","name":"Synthetic app","pattern_type":"stix","pattern":"[app:id = 'com.example']"}`
			const domainIOC = `{"type":"indicator","spec_version":"2.1","id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c43","created":"2026-11-27T00:00:00Z","modified":"2026-11-27T00:00:00Z","valid_from":"2026-11-27T00:00:00Z","name":"Synthetic domain","pattern_type":"stix","pattern":"[domain-name:value = 'spyware.example']"}`
			const ipIOC = `{"type":"indicator","spec_version":"2.1","id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c44","created":"2026-11-27T00:00:00Z","modified":"2026-11-27T00:00:00Z","valid_from":"2026-11-27T00:00:00Z","name":"Synthetic IP","pattern_type":"stix","pattern":"[ipv4-addr:value = '192.0.2.34']"}`
			indicators := []string{appIOC, domainIOC}
			if variant == "positive" {
				indicators = append(indicators, ipIOC)
			}
			bundle := json.RawMessage(`{"type":"bundle","id":"bundle--ccfdb201-aad2-46a0-9a11-7667e7997c42","objects":[` + strings.Join(indicators, ",") + `]}`)
			c := Config{ADB: "MUST_NEVER_RUN", Python: python, PythonSHA256: hash(python), EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"), PythonSandbox: &process.SandboxConfig{BubblewrapSHA256: hash("/usr/bin/bwrap"), PrlimitSHA256: hash("/usr/bin/prlimit")}, MVT: &modules.MVTConfig{Script: script, SHA256: hash(script), Version: mvtVersion, Runtime: process.PythonRuntime{Archive: runtimeArchive, SHA256: hash(runtimeArchive)}}, IOC: syntheticIOCWithBundleUpdatedAt(t, filepath.Join(root, "ioc"), bundle, updated)}
			if variant == "app-only-indicators" {
				c.IOC = syntheticIOC(t, filepath.Join(root, "app-only-ioc"))
			}
			if variant == "wrong-version" {
				c.MVT.Version = "wrong-version"
			}
			if variant == "positive" {
				rules := filepath.Join(root, "broken.yar")
				if err := os.WriteFile(rules, []byte(`rule broken { condition: }`), 0600); err != nil {
					t.Fatal(err)
				}
				c.NativeEngines = []engines.CapturedConfig{{Kind: "yara", ExecutableSHA256: hash("/usr/bin/yara"), RulesPath: rules, RulesSHA256: hash(rules), RulesFormat: "yar", Publisher: "Synthetic", Version: "fixture", License: "CC0-1.0", Expires: time.Now().Add(time.Hour)}}
			}
			if _, _, err := ImportIntrusionLogs(context.Background(), c, source, false); err == nil {
				t.Fatal("missing consent accepted")
			}
			report, casePath, err := ImportIntrusionLogs(context.Background(), c, source, true)
			if err != nil {
				t.Fatal(err)
			}
			keys, _ := filepath.Glob(filepath.Join(c.KeyRoot, "*.key"))
			if len(keys) != 1 {
				t.Fatal("unexpected owner keys")
			}
			opened, err := vault.Open(casePath, keys[0])
			if err != nil {
				t.Fatal(err)
			}
			raw, err := opened.ReadVerified("intrusion.import.json")
			if err != nil {
				t.Fatal(err)
			}
			var imported acquisition.Import
			if json.Unmarshal(raw, &imported) != nil || !imported.Complete || imported.Format != acquisition.FormatIntrusionLogs {
				t.Fatal("missing complete input inventory")
			}
			for _, file := range imported.Files {
				data, err := opened.ReadVerified(file.Artifact)
				if err != nil || !bytes.Equal(data, files[file.Path]) {
					t.Fatal("source bytes changed", file.Path, err)
				}
			}
			// The common saved-ZIP verifier reconstructs the exact original encrypted chunks.
			snapshot, err := snapshotBugreport(context.Background(), imported, opened)
			if err != nil {
				t.Fatal(err)
			}
			retained := make([]byte, snapshot.Size())
			_, err = snapshot.ReadAt(retained, 0)
			snapshot.Close()
			if err != nil || !bytes.Equal(original, retained) {
				t.Fatal("original ZIP not retained", err)
			}
			status, reasonCode, yara := "", "", ""
			for _, check := range report.Checks {
				if check.ID == "mvt" {
					status, reasonCode = check.Status, check.ReasonCode
				}
				if check.ID == "yara" {
					yara = check.Status
				}
			}
			if report.Conclusion != "INCONCLUSIVE" {
				t.Fatal("scope inflated", report.Conclusion)
			}
			valid := variant == "positive" || variant == "negative" || variant == "domain-match" || variant == "domain-lookalike"
			if variant == "expired-source" {
				if status != "BLOCKED" || reasonCode != "EXPIRED" || len(report.Findings) != 0 {
					t.Fatalf("expired source influenced the analysis: %s, %+v", status, report.Findings)
				}
				for _, entry := range opened.Entries {
					if entry.Name == "mvt.analysis.json" || entry.Name == "mvt.failure.json" {
						t.Fatal("an expired source reached the MVT worker")
					}
				}
			} else if !valid {
				if status != "FAILED" {
					t.Fatal("invalid logs accepted", status)
				}
				failure, err := opened.ReadVerified("mvt.failure.json")
				if err != nil {
					t.Fatal("missing failure diagnostics", err)
				}
				if (variant == "invalid-ioc-field" || variant == "app-only-indicators") && !strings.Contains(string(failure), "MVT reported an internal") {
					t.Fatal("swallowed upstream failure not identified", string(failure))
				}
			} else {
				if status != "PARTIAL" {
					failure, _ := opened.ReadVerified("mvt.failure.json")
					t.Fatalf("MVT failed: %s %s", status, failure)
				}
				raw, err = opened.ReadVerified("mvt.analysis.json")
				if err != nil {
					t.Fatal(err)
				}
				var analysis modules.MVTResponse
				if json.Unmarshal(raw, &analysis) != nil || analysis.Mode != "INTRUSION_LOGS_IMPORT" || !analysis.Executed || analysis.Intrusion == nil {
					t.Fatal("missing MVT accounting")
				}
				summary := analysis.Intrusion
				if summary.Events != 5 || summary.Duplicates != 1 || summary.UniqueEvents["future_event"] != 1 || len(summary.Files) != 3 {
					t.Fatalf("bad full coverage: %+v", summary)
				}
				unprocessed := false
				for _, f := range summary.Files {
					if f.Path == "evidence.py" && f.Status == "UNPROCESSED" {
						unprocessed = true
					}
				}
				if !unprocessed {
					t.Fatal("non-text input silently dropped")
				}
				checkIntrusionTimeline(t, opened, report, imported)
				checkIntrusionEventCoverage(t, opened, report)
				if variant == "positive" {
					service := New(c)
					if _, err := service.OpenSavedCase(t.Context(), casePath, keys[0]); err != nil {
						t.Fatal(err)
					}
					view, err := service.IntrusionTimeline(t.Context(), report.CaseID)
					if err != nil || len(view.Timeline.Links) != 1 || view.CaseID != report.CaseID || len(view.Sources) != 2 {
						t.Fatalf("saved timeline preview lost evidence: %+v (%v)", view, err)
					}
					checkIntrusionSourceCitations(t, opened, report)
				}
				if (len(analysis.Findings) > 0) != (variant == "positive" || variant == "domain-match" || variant == "domain-lookalike") {
					t.Fatalf("wrong IOC result: %+v", analysis.Findings)
				}
				if variant == "domain-lookalike" {
					checkReviewedDNSLookalike(t, opened, report)
				}
				if variant == "domain-match" && len(report.Findings) != len(analysis.Findings) {
					t.Fatal("an exact DNS indicator observation was excluded")
				}
				if variant == "domain-match" {
					checkExactDNSSource(t, opened, report)
				}
				freshness := "CURRENT"
				if variant == "domain-match" {
					freshness = "STALE"
				}
				checkSavedMVTIOCFreshness(t, opened, report, freshness)
				if variant == "positive" && len(analysis.Findings) != 5 {
					t.Fatalf("DNS, connection and process checks did not all match: %+v", analysis.Findings)
				}
				if variant == "positive" && yara != "PARTIAL" {
					t.Fatal("independent YARA failure lost", yara)
				}
			}
			if _, err = vault.Verify(casePath); err != nil {
				t.Fatal(err)
			}
			if err = vault.Export(casePath, filepath.Join(root, "complete.zip")); err != nil {
				t.Fatal(err)
			}
			if err = os.Remove(source); err != nil {
				t.Fatal(err)
			}
			if variant == "positive" || variant == "domain-lookalike" || variant == "domain-match" {
				replay, replayPath, err := Reanalyze(context.Background(), c, casePath, keys[0])
				if err != nil || replay == nil || variant == "positive" && len(replay.Findings) == 0 {
					t.Fatal("replay lost original logs", err)
				}
				if _, err = vault.Verify(replayPath); err != nil {
					t.Fatal(err)
				}
				derivative, err := vault.Open(replayPath, filepath.Join(c.KeyRoot, replay.CaseID+".key"))
				if err != nil {
					t.Fatal(err)
				}
				if variant == "domain-lookalike" {
					checkReviewedDNSLookalike(t, derivative, replay)
				}
				if variant == "domain-match" {
					checkExactDNSSource(t, derivative, replay)
				}
				if variant == "positive" {
					checkIntrusionSourceCitations(t, derivative, replay)
				}
				raw, err := derivative.ReadVerified("intrusion.import.json")
				var replayInput acquisition.Import
				if err != nil || json.Unmarshal(raw, &replayInput) != nil {
					t.Fatalf("missing replay inventory: %v", err)
				}
				checkIntrusionTimeline(t, derivative, replay, replayInput)
				checkIntrusionEventCoverage(t, derivative, replay)
			}
		})
	}
}

func checkIntrusionEventCoverage(t *testing.T, opened *vault.Vault, report *model.Report) {
	t.Helper()
	raw, err := opened.ReadVerified(mvtIntrusionCoverageArtifact)
	var coverage struct {
		ImportSHA256 string                       `json:"import_sha256"`
		EngineSHA256 string                       `json:"engine_sha256"`
		Modules      []mvtIntrusionModuleCoverage `json:"modules"`
	}
	if err != nil || json.Unmarshal(raw, &coverage) != nil || len(coverage.Modules) != len(mvtIntrusionKinds) {
		t.Fatalf("missing authenticated event coverage: %s (%v)", raw, err)
	}
	for i, row := range coverage.Modules {
		kind := mvtIntrusionKinds[i]
		copies := 0
		if kind == "dns_event" {
			copies = 1
		}
		want := mvtIntrusionModuleCoverage{ResultFile: kind + ".json", Originals: 1, Reported: 1, Verified: 1, IdenticalCopies: copies}
		if row != want {
			t.Fatalf("incorrect verified input and output coverage: %+v", row)
		}
	}
	for name, sum := range map[string]string{"intrusion.import.json": coverage.ImportSHA256, "mvt.analysis.json": coverage.EngineSHA256} {
		data, err := opened.ReadVerified(name)
		if err != nil || sum != fmt.Sprintf("%x", sha256.Sum256(data)) {
			t.Fatalf("coverage digest for %s is invalid: %v", name, err)
		}
	}
	for _, check := range report.Checks {
		if check.ID == "mvt-intrusion-event-coverage" && check.Status == "COMPLETED" && check.Artifact == mvtIntrusionCoverageArtifact &&
			check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(raw)) {
			return
		}
	}
	t.Fatal("missing event coverage in the signed report")
}

func checkIntrusionSourceCitations(t *testing.T, opened *vault.Vault, report *model.Report) {
	t.Helper()
	raw, err := opened.ReadVerified(mvtIntrusionSourcesArtifact)
	var review struct {
		Scoped       int                             `json:"scoped_observations"`
		SourceSHA256 string                          `json:"source_sha256"`
		Citations    map[string]mvtIntrusionCitation `json:"source_by_finding"`
	}
	if err != nil || json.Unmarshal(raw, &review) != nil || review.Scoped != 5 || len(review.Citations) != 5 {
		t.Fatalf("signed source accounting is incomplete: %s (%v)", raw, err)
	}
	checkLinked := false
	for _, check := range report.Checks {
		if check.ID == "mvt-intrusion-source-references" && check.Artifact == mvtIntrusionSourcesArtifact &&
			check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(raw)) {
			checkLinked = true
		}
	}
	analysis, err := opened.ReadVerified("mvt.analysis.json")
	if !checkLinked || err != nil || review.SourceSHA256 != fmt.Sprintf("%x", sha256.Sum256(analysis)) {
		t.Fatal("source accounting is detached from report or engine output", err)
	}
	expected := map[string]struct {
		path            string
		line, copies, n int
	}{"dns_event.json": {"logs/events.txt", 1, 2, 2}, "connect_event.json": {"overlap.TXT", 2, 1, 2},
		"security_event.json": {"logs/events.txt", 2, 1, 1}}
	counts := map[string]int{}
	for _, finding := range report.Findings {
		assessment := finding.Assessment
		if assessment == nil || assessment.OutputReference == nil || assessment.Classification != model.UncorroboratedAnomaly {
			t.Fatalf("source process altered or lost the finding assessment: %+v", finding)
		}
		ref := *assessment.OutputReference
		record := review.Citations[finding.ID]
		want := expected[ref.ResultFile]
		if record.Artifact != finding.Artifact || record.SHA256 != assessment.ArtifactSHA256 || record.Output != ref ||
			ref.SourcePath != want.path || ref.SourceLine != want.line || ref.ResultRow != 1 ||
			ref.AlertRow < 1 || ref.AlertRow > 5 || finding.ID != fmt.Sprintf("mvt-%d", ref.AlertRow) || record.Copies != want.copies {
			t.Fatalf("wrong original source citation: %+v", record)
		}
		counts[ref.ResultFile]++
	}
	for filename, want := range expected {
		if counts[filename] != want.n {
			t.Fatalf("%s has %d findings, expected %d", filename, counts[filename], want.n)
		}
	}
}

func checkSavedMVTIOCFreshness(t *testing.T, opened *vault.Vault, report *model.Report, want string) {
	t.Helper()
	status := "COMPLETED"
	if want == "STALE" {
		status = "PARTIAL"
	}
	raw, err := opened.ReadVerified("mvt.provenance.json")
	var provenance struct {
		Health string    `json:"ioc_health"`
		At     time.Time `json:"assessed_at"`
	}
	if err != nil || json.Unmarshal(raw, &provenance) != nil || provenance.Health != want || provenance.At.IsZero() {
		t.Fatal("missing authenticated IOC freshness", err, provenance)
	}
	for _, check := range report.Checks {
		if check.ID == "mvt-ioc-freshness" && check.Status == status && check.ReasonCode == want && check.Artifact == "mvt.provenance.json" &&
			check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(raw)) {
			return
		}
	}
	t.Fatal("the report did not preserve the signed freshness assessment")
}

func checkExactDNSSource(t *testing.T, opened *vault.Vault, report *model.Report) {
	t.Helper()
	if len(report.Findings) != 1 {
		t.Fatalf("incorrect exact DNS finding scope: %+v", report.Findings)
	}
	finding := report.Findings[0]
	assessment := finding.Assessment
	if assessment == nil || assessment.OutputReference == nil || assessment.Classification != model.UncorroboratedAnomaly {
		t.Fatalf("exact DNS finding lacks a scoped source: %+v", finding)
	}
	ref := assessment.OutputReference
	original, err := opened.ReadVerified(finding.Artifact)
	if err != nil || ref.SourcePath != "logs/events.txt" || ref.SourceLine != 1 || ref.ResultFile != "dns_event.json" ||
		ref.ResultRow != 1 || ref.AlertRow != 1 || assessment.ArtifactSHA256 != fmt.Sprintf("%x", sha256.Sum256(original)) ||
		!bytes.HasPrefix(original, []byte(`{"dns_event":{"event_time":1746979200000,"hostname":"spyware.example"`)) {
		t.Fatalf("incorrect exact DNS finding citation: %+v (%v)", ref, err)
	}
}

func checkReviewedDNSLookalike(t *testing.T, opened *vault.Vault, report *model.Report) {
	t.Helper()
	if len(report.Findings) != 0 {
		t.Fatalf("DNS lookalike counted as a finding: %+v", report.Findings)
	}
	raw, err := opened.ReadVerified(mvtDNSReviewArtifact)
	if err != nil {
		t.Fatal("missing authenticated DNS review", err)
	}
	var review struct {
		Schema     int
		Reviewed   int
		Mismatches []mvtDNSObservation
	}
	if json.Unmarshal(raw, &review) != nil || review.Schema != 3 || review.Reviewed != 1 || len(review.Mismatches) != 1 ||
		review.Mismatches[0].Host != "spyware.example.invalid" || review.Mismatches[0].Indicator != "spyware.example" ||
		review.Mismatches[0].AlertRow != 1 {
		t.Fatalf("incorrect DNS review: %s", raw)
	}
	source := review.Mismatches[0].Original
	if source == nil || source.Path != "logs/events.txt" || source.Line != 1 || source.Copies != 2 {
		t.Fatalf("incorrect exact DNS source or duplicate accounting: %+v", source)
	}
	original, err := opened.ReadVerified(source.Artifact)
	if err != nil || source.SHA256 != fmt.Sprintf("%x", sha256.Sum256(original)) ||
		!bytes.HasPrefix(original, []byte(`{"dns_event":{"event_time":1746979200000,"hostname":"spyware.example.invalid"`)) {
		t.Fatalf("missing authenticated original DNS line: %v", err)
	}
}

func checkIntrusionTimeline(t *testing.T, opened *vault.Vault, report *model.Report, imported acquisition.Import) {
	t.Helper()
	raw, err := opened.ReadVerified("intrusion.timeline.json")
	if err != nil {
		t.Fatal(err)
	}
	var record struct {
		SourceHash map[string]string                `json:"original_sha256"`
		Timeline   modules.IntrusionNetworkTimeline `json:"timeline"`
	}
	if err := json.Unmarshal(raw, &record); err != nil || len(record.Timeline.Links) != 1 || record.Timeline.Matched != 1 {
		t.Fatalf("unexpected timeline: %+v (%v)", record, err)
	}
	byPath := map[string]acquisition.ImportedFile{}
	for _, file := range imported.Files {
		byPath[file.Path] = file
	}
	dns, connection := byPath["logs/events.txt"], byPath["overlap.TXT"]
	link := record.Timeline.Links[0]
	if link.DNS.Artifact != dns.Artifact || link.DNS.Line != 1 || record.SourceHash[dns.Artifact] != dns.SHA256 ||
		link.Connection.Artifact != connection.Artifact || link.Connection.Line != 2 || record.SourceHash[connection.Artifact] != connection.SHA256 ||
		link.Connection.TimeMS-link.DNS.TimeMS != 1000 {
		t.Fatalf("link lost original evidence provenance: %+v", link)
	}
	for _, check := range report.Checks {
		if check.ID == "intrusion-network-timeline" && check.Status == "PARTIAL" &&
			check.Artifact == "intrusion.timeline.json" && check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(raw)) {
			return
		}
	}
	t.Fatal("timeline coverage absent from the signed report")
}
