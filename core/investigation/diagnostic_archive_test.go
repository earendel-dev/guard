package investigation

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

func TestIOSDiagnosticIPSCoverageUsesVerifiedArchive(t *testing.T) {
	header := `{"bug_type":"309","name":"Synthetic App","bundleID":"example.fixture","build_version":"2","incident_id":"11111111-2222-3333-4444-555555555555","timestamp":"2026-11-28 01:02:03.0000 +0000"}` + "\r\n"
	body := `{
		"incident":"11111111-2222-3333-4444-555555555555",
		"captureTime":"2026-11-28 06:02:02.5000 +0500","procLaunch":"2026-11-28T01:00:01Z",
		"procName":"Synthetic App","pid":17,"parentProc":"launchd","parentPid":1,
		"exception":{"type":"EXC_CRASH","signal":"SIGABRT"},
		"termination":{"namespace":"SIGNAL","code":18446744073709551615},
		"faultingThread":1,
		"threads":[{"frames":[{"imageIndex":1,"imageOffset":88}]},{"frames":[
			{"imageIndex":0,"imageOffset":0},{"imageIndex":1,"imageOffset":18446744073709551614},
			{"imageIndex":0,"imageOffset":32},{"imageIndex":2,"imageOffset":1}
		]}],
		"usedImages":[
			{"uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","name":"Fixture Module","size":32,"path":"IMAGE_PATH_ONLY_IN_ORIGINAL"},
			{"uuid":"bbbbbbbb-cccc-dddd-eeee-ffffffffffff","size":18446744073709551615}
		],
		"asi":{"fixture":["BODY_PRESENT_ONLY_IN_ORIGINAL"]}
	}` + "\r\n"
	fixtures := []struct{ name, text, state string }{
		{"logs/synthetic.ips", header + body, "PARSED"},
		{"logs/conflicting.ips", header + `{"incident":"other","pid":8}`, "PARSED"},
		{"logs/no-body.ips", header, "PARSED"},
		{"logs/stackshot.ips", `{"bug_type":"288","incident_id":"other"}` + "\n{}", "UNSUPPORTED_TYPE"},
		{"logs/ambiguous.ips", `{"bug_type":"309","bug_type":"288"}` + "\n{}", "INVALID_HEADER"},
		{"logs/overlong.ips", strings.Repeat(" ", 8192) + "\n{}", "HEADER_LIMIT"},
		{"logs/truncated.ips", `{"bug_type":"309"}`, "INCOMPLETE_HEADER"},
		{"logs/unrecognized.txt", header, ""},
	}
	var buffer bytes.Buffer
	gzipWriter := gzip.NewWriter(&buffer)
	archive := tar.NewWriter(gzipWriter)
	for _, fixture := range fixtures {
		if err := archive.WriteHeader(&tar.Header{Name: fixture.name, Mode: 0600, Size: int64(len(fixture.text))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(fixture.text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	source := filepath.Join(root, "sysdiagnose.tar.gz")
	if err := os.WriteFile(source, buffer.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	config := Config{EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	report, caseRoot, err := PreserveBackup(t.Context(), config, source, vault.IOSDiagnosticArchive, true)
	if err != nil || report.Conclusion != "INCONCLUSIVE" || len(report.Findings) != 0 {
		t.Fatalf("crash metadata changed investigation interpretation: %v", err)
	}
	opened, err := vault.Open(caseRoot, filepath.Join(config.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := opened.ReadVerified("ios.diagnostic.inventory.json")
	var inventory acquisition.DiagnosticInventory
	if err != nil || json.Unmarshal(raw, &inventory) != nil || inventory.Schema != 2 ||
		inventory.SourceSHA256 != fmt.Sprintf("%x", sha256.Sum256(buffer.Bytes())) || len(inventory.Members) != len(fixtures) {
		t.Fatal("diagnostic inventory was not preserved or bound to the original", err)
	}
	want := acquisition.DiagnosticIPSCoverage{Files: 7, Parsed: 3, Unsupported: 1, Invalid: 2, Limited: 1,
		Body: acquisition.DiagnosticIPSBodyCoverage{Parsed: 1, Missing: 1, Unbound: 1}}
	if inventory.IPSCoverage == nil || *inventory.IPSCoverage != want || bytes.Contains(raw, []byte("BODY_PRESENT_ONLY_IN_ORIGINAL")) || bytes.Contains(raw, []byte("IMAGE_PATH_ONLY_IN_ORIGINAL")) {
		t.Fatalf("incorrect IPS coverage: %+v", inventory.IPSCoverage)
	}
	for i, fixture := range fixtures {
		member := inventory.Members[i]
		state := ""
		if member.IPS != nil {
			state = member.IPS.State
		}
		if member.Name != fixture.name || state != fixture.state {
			t.Fatalf("member coverage mismatch for %s: %+v", fixture.name, member.IPS)
		}
	}
	extracted := inventory.Members[0].IPS
	if extracted.HeaderSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(header))) || extracted.BundleID != "example.fixture" || extracted.Timestamp != "2026-11-28 01:02:03.0000 +0000" {
		t.Fatalf("metadata or exact first-line citation lost: %+v", extracted)
	}
	context := extracted.Body
	if context == nil || context.State != "PARSED" || context.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(body))) ||
		context.CapturedAt == nil || context.CapturedAt.Format("2006-01-02T15:04:05.999999999Z07:00") != "2026-11-28T01:02:02.5Z" ||
		context.LaunchedAt == nil || context.PID == nil || *context.PID != 17 || context.ParentPID == nil || *context.ParentPID != 1 ||
		context.ParentProcess != "launchd" || context.Exception != "EXC_CRASH" || context.Signal != "SIGABRT" ||
		context.TerminationNamespace != "SIGNAL" || context.TerminationCode != "18446744073709551615" {
		t.Fatalf("incorrect body context or source digest: %+v", context)
	}
	stack := context.Stack
	if stack == nil || stack.State != "PARTIAL" || stack.Thread == nil || *stack.Thread != 1 || stack.Total != 4 || stack.Unresolved != 2 || stack.Omitted != 0 || len(stack.Frames) != 2 ||
		stack.Frames[0] != (acquisition.DiagnosticIPSFrame{Index: 0, Image: 0, UUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Name: "Fixture Module", Offset: "0"}) ||
		stack.Frames[1] != (acquisition.DiagnosticIPSFrame{Index: 1, Image: 1, UUID: "bbbbbbbb-cccc-dddd-eeee-ffffffffffff", Offset: "18446744073709551614"}) {
		t.Fatalf("incorrect frame-to-image links: %+v", stack)
	}
	if other := inventory.Members[1].IPS.Body; other.State != "UNBOUND_INCIDENT" || other.PID != nil {
		t.Fatalf("contradictory incident was displayed as context: %+v", other)
	}
	verified := map[string]bool{}
	for _, check := range report.Checks {
		if check.ID == "ios-diagnostic-crash-metadata" || check.ID == "ios-diagnostic-crash-body" {
			verified[check.ID] = check.Status == "PARTIAL" && check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(raw))
		}
	}
	if !verified["ios-diagnostic-crash-metadata"] || !verified["ios-diagnostic-crash-body"] {
		t.Fatal("report did not link the partial crash coverage")
	}
	if view, err := readIOSCrashContext(t.Context(), opened, strings.Repeat("b", 64)); err == nil || view != nil {
		t.Fatal("signed diagnostic viewer accepted a mismatched digest")
	}
	service := New(config)
	if _, err := service.OpenSavedCase(t.Context(), caseRoot, filepath.Join(config.KeyRoot, report.CaseID+".key")); err != nil {
		t.Fatal(err)
	}
	checkCrashView := func(id string) {
		t.Helper()
		view, err := service.IOSCrashContext(t.Context(), id)
		if err != nil || view == nil || view.CaseID != id || view.SHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) ||
			view.SourceSHA256 != inventory.SourceSHA256 || len(view.Records) != want.Files ||
			view.Records[0].Member != fixtures[0].name || view.Records[0].IPS.Body.SHA256 != context.SHA256 ||
			view.Records[0].IPS.Body.Stack == nil || len(view.Records[0].IPS.Body.Stack.Frames) != 2 {
			t.Fatalf("crash viewer lost its evidence: %+v (%v)", view, err)
		}
	}
	checkCrashView(report.CaseID)
	if err = os.Rename(source, filepath.Join(root, "moved-original.tar.gz")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		replayed, replayRoot, err := Reanalyze(t.Context(), config, caseRoot, filepath.Join(config.KeyRoot, report.CaseID+".key"))
		if err != nil || replayed.Conclusion != "INCONCLUSIVE" || len(replayed.Findings) != 0 {
			t.Fatalf("diagnostic replay %d failed: %v", i, err)
		}
		derivative, err := vault.Open(replayRoot, filepath.Join(config.KeyRoot, replayed.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		again, err := derivative.ReadVerified("ios.diagnostic.inventory.json")
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("diagnostic replay %d changed or omitted the verified metadata: %v", i, err)
		}
		if err = vault.Export(replayRoot, filepath.Join(root, fmt.Sprintf("replay-%d.zip", i))); err != nil {
			t.Fatal(err)
		}
		if _, err := service.OpenSavedCase(t.Context(), replayRoot, filepath.Join(config.KeyRoot, replayed.CaseID+".key")); err != nil {
			t.Fatal(err)
		}
		checkCrashView(replayed.CaseID)
		if view, err := service.IOSCrashContext(t.Context(), report.CaseID); err == nil || view != nil {
			t.Fatal("crash viewer accepted a different case")
		}
		report, caseRoot = replayed, replayRoot
	}
	corrupted := bytes.Clone(buffer.Bytes())
	corrupted[len(corrupted)-8] ^= 1
	corruptSource := filepath.Join(root, "corrupt-sysdiagnose.tar.gz")
	if err = os.WriteFile(corruptSource, corrupted, 0600); err != nil {
		t.Fatal(err)
	}
	failedReport, failedRoot, err := PreserveBackup(t.Context(), config, corruptSource, vault.IOSDiagnosticArchive, true)
	if err != nil || failedReport == nil {
		t.Fatal("late gzip failure discarded the preserved case", err)
	}
	for _, check := range failedReport.Checks {
		if (check.ID == "ios-diagnostic-crash-metadata" || check.ID == "ios-diagnostic-crash-body") && (check.Status != "NOT_RUN" || check.Artifact != "") {
			t.Fatalf("unverified archive yielded a crash metadata claim: %+v", check)
		}
	}
	failedVault, err := vault.Open(failedRoot, filepath.Join(config.KeyRoot, failedReport.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = failedVault.ReadVerified("ios.diagnostic.inventory.json"); err == nil {
		t.Fatal("a partially decoded diagnostic inventory was committed without its valid gzip footer")
	}
	// Valid gzip bytes must still agree with the whole-file hash in the source case.
	wrongIndex, err := vault.New(config.EvidenceRoot, config.KeyRoot)
	if err != nil {
		t.Fatal(err)
	}
	archiveIndex, err := wrongIndex.PutBackup(t.Context(), bytes.NewReader(buffer.Bytes()), int64(buffer.Len()), vault.IOSDiagnosticArchive)
	if err != nil {
		t.Fatal(err)
	}
	archiveIndex.Complete, archiveIndex.SHA256 = true, strings.Repeat("a", 64)
	for name, record := range map[string]any{
		"backup.json": archiveIndex,
		"report.json": model.Report{Schema: 1, CaseID: wrongIndex.ID},
	} {
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if err = wrongIndex.Put(name, raw); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = wrongIndex.Finalize(); err != nil {
		t.Fatal(err)
	}
	failedReport, failedRoot, err = Reanalyze(t.Context(), config, wrongIndex.Root, filepath.Join(config.KeyRoot, wrongIndex.ID+".key"))
	if err != nil || failedReport == nil {
		t.Fatal("archive digest mismatch should preserve an exportable derivative", err)
	}
	failedVault, err = vault.Open(failedRoot, filepath.Join(config.KeyRoot, failedReport.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = failedVault.ReadVerified("ios.diagnostic.failure.json"); err != nil {
		t.Fatal("mismatched reconstructed archive digest was not retained as a failure", err)
	}

	openSignedFixture := func(saved []byte) *vault.Vault {
		t.Helper()
		copy, err := vault.New(config.EvidenceRoot, config.KeyRoot)
		if err != nil {
			t.Fatal(err)
		}
		copiedIndex, err := copy.PutBackup(t.Context(), bytes.NewReader(buffer.Bytes()), int64(buffer.Len()), vault.IOSDiagnosticArchive)
		if err != nil {
			t.Fatal(err)
		}
		copiedIndex.Complete = true
		encodedIndex, err := json.Marshal(copiedIndex)
		if err != nil {
			t.Fatal(err)
		}
		if err := copy.Put("backup.json", encodedIndex); err != nil {
			t.Fatal(err)
		}
		if err := copy.Put(diagnosticInventoryArtifact, saved); err != nil {
			t.Fatal(err)
		}
		if _, err := copy.Finalize(); err != nil {
			t.Fatal(err)
		}
		opened, err := vault.Open(copy.Root, filepath.Join(config.KeyRoot, copy.ID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		return opened
	}
	changed := bytes.Replace(raw, []byte(`"image_offset":"0"`), []byte(`"image_offset":"7"`), 1)
	if view, err := readIOSCrashContext(t.Context(), openSignedFixture(changed), fmt.Sprintf("%x", sha256.Sum256(changed))); err == nil || view != nil {
		t.Fatal("the viewer displayed signed crash fields that disagreed with the original")
	}
	inventory.Schema, context.Stack = 1, nil
	legacy, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	view, err := readIOSCrashContext(t.Context(), openSignedFixture(legacy), fmt.Sprintf("%x", sha256.Sum256(legacy)))
	if err != nil || len(view.Records) != want.Files || view.Records[0].IPS.Body.Stack != nil {
		t.Fatal("older signed schema no longer opens with its recorded scope", err)
	}
}

func TestIOSDiagnosticArchivePreservesOriginalAndLimitsInventory(t *testing.T) {
	makeArchive := func(name string, link bool) []byte {
		t.Helper()
		var buffer bytes.Buffer
		compressed := gzip.NewWriter(&buffer)
		archive := tar.NewWriter(compressed)
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: 7}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte("fixture")); err != nil {
			t.Fatal(err)
		}
		if link {
			if err := archive.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "../../ignored"}); err != nil {
				t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		if err := compressed.Close(); err != nil {
			t.Fatal(err)
		}
		return buffer.Bytes()
	}
	valid := makeArchive("sysdiagnose/fixture.log", false)
	checksumError := bytes.Clone(valid)
	checksumError[len(checksumError)-8] ^= 1
	var oversized bytes.Buffer
	compressed := gzip.NewWriter(&oversized)
	header := tar.NewWriter(compressed)
	if err := header.WriteHeader(&tar.Header{Name: "oversized.log", Size: 513 << 20}); err != nil {
		t.Fatal(err)
	}
	// Only the header is needed to exercise rejection before payload processing.
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, status string
		data         []byte
	}{
		{"normal", "COMPLETED", valid},
		{"links are not followed", "PARTIAL", makeArchive("sysdiagnose/fixture.log", true)},
		{"traversal", "FAILED", makeArchive("../fixture.log", false)},
		{"corrupt gzip checksum", "FAILED", checksumError},
		{"second gzip member", "FAILED", append(bytes.Clone(valid), valid...)},
		{"oversized member", "FAILED", oversized.Bytes()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			source := filepath.Join(dir, "sysdiagnose.tar.gz")
			if err := os.WriteFile(source, tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			config := Config{EvidenceRoot: filepath.Join(dir, "cases"), KeyRoot: filepath.Join(dir, "keys")}
			report, root, err := PreserveBackup(t.Context(), config, source, vault.IOSDiagnosticArchive, true)
			if err != nil || report.Conclusion != "INCONCLUSIVE" || len(report.Findings) != 0 {
				t.Fatalf("unexpected interpretation of diagnostic archive: %v", err)
			}
			key := filepath.Join(config.KeyRoot, report.CaseID+".key")
			opened, err := vault.Open(root, key)
			if err != nil {
				t.Fatal(err)
			}
			checks := make(map[string]string)
			for _, check := range report.Checks {
				checks[check.ID] = check.Status
			}
			if checks["ios-diagnostic-inventory"] != tc.status || checks["backup-content-analysis"] != "NOT_RUN" {
				t.Fatalf("incorrect diagnostic coverage: %v", checks)
			}
			rawAudit, err := opened.ReadVerified("audit.jsonl")
			if err != nil {
				t.Fatal(err)
			}
			events, err := audit.Parse(rawAudit)
			if err != nil {
				t.Fatal(err)
			}
			var states []string
			for _, event := range events {
				if event.Kind == "analysis" && event.Subject == "ios-diagnostic-inventory" {
					states = append(states, event.Status)
				}
			}
			if len(states) != 2 || states[0] != "STARTED" || states[1] != tc.status || bytes.Contains(rawAudit, []byte("fixture.log")) {
				t.Fatal("audit did not capture the inventory outcome or included an archive member name", states)
			}
			if tc.status != "FAILED" {
				raw, err := opened.ReadVerified("ios.diagnostic.inventory.json")
				var inventory acquisition.DiagnosticInventory
				if err != nil || json.Unmarshal(raw, &inventory) != nil || inventory.SourceSHA256 != fmt.Sprintf("%x", sha256.Sum256(tc.data)) || len(inventory.Members) == 0 || inventory.Members[0].Name != "sysdiagnose/fixture.log" {
					t.Fatalf("inventory did not bind to preserved archive: %v", err)
				}
			} else if _, err := opened.ReadVerified("ios.diagnostic.failure.json"); err != nil {
				t.Fatal("encrypted diagnostic was not saved", err)
			}
			destination := filepath.Join(dir, "recovered")
			if _, err = vault.RestoreBackup(t.Context(), root, key, destination, true); err != nil {
				t.Fatal(err)
			}
			restored, err := os.ReadFile(filepath.Join(destination, "original-backup.bin"))
			if err != nil || !bytes.Equal(restored, tc.data) {
				t.Fatal("recovery changed original diagnostic bytes", err)
			}
		})
	}
}
