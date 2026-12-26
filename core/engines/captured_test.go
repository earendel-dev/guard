package engines

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/process"
)

func TestLargeZIPCoverageUsesTheClamAVMemberAllowance(t *testing.T) {
	const entries = process.ClamAVArchiveMembers + 1
	var encoded bytes.Buffer
	archive := zip.NewWriter(&encoded)
	for i := range entries {
		member, err := archive.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("entry-%05d", i), Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = member.Write([]byte("inert")); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	ordinary, large := zipCoverageForScan(encoded.Bytes(), false), zipCoverageForScan(encoded.Bytes(), true)
	if ordinary == nil || ordinary.Status != "PARTIAL" || large == nil || large.Status != "COMPLETED" || large.Entries != entries {
		t.Fatalf("archive member accounting does not match the profiles: ordinary %+v, large %+v", ordinary, large)
	}
}

func TestCapturedAccounting(t *testing.T) {
	inputs := map[string][]byte{"a.txt": []byte("one"), "b.txt": []byte("two")}
	for _, test := range []struct {
		kind, output string
		valid        bool
	}{
		{"yara", "", true},
		{"yara", "Fixture /evidence/a.txt\n", true},
		{"yara", "Fixture /evidence/missing.txt\n", false},
		{"yara", "warning: incomplete scan", false},
		{"clamav", "/evidence/a.txt: OK\n/evidence/b.txt: Fixture.UNOFFICIAL FOUND\n", true},
		{"clamav", "/evidence/a.txt: OK\n", false},
		{"clamav", "/evidence/a.txt: permission denied ERROR\n/evidence/b.txt: OK\n", true},
		{"clamav", "/evidence/a.txt: permission denied ERROR\n/evidence/a.txt: OK\n/evidence/b.txt: OK\n", false},
		{"clamav", "/evidence/a.txt: OK\nAn engine-wide error\n/evidence/b.txt: permission denied ERROR\n", false},
		{"clamav", "/evidence/a.txt: OK\n/evidence/../b.txt: OK\n", false},
		{"clamav", "/evidence/a.txt: OK\n/evidence/a.txt: Fixture FOUND\n/evidence/b.txt: OK\n", false},
		{"other", "", false},
	} {
		rows, err := ParseCapturedOutput(test.kind, []byte(test.output), inputs)
		if (err == nil) != test.valid {
			t.Fatalf("%s %q: %v", test.kind, test.output, err)
		}
		if err == nil && (len(rows) != 2 || len(rows[0].SHA256) != 64) {
			t.Fatal("missing exact artifact hashes")
		}
	}
	rows, err := ParseCapturedOutput("clamav", []byte("/evidence/a.txt: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n/evidence/b.txt: OK\n"), inputs)
	if err != nil || rows[0].Status != "PARTIAL" {
		t.Fatal("scan limits treated as full coverage", rows, err)
	}
}

func TestClamAVRetainsIndependentFileResultsWhenAnotherFileErrors(t *testing.T) {
	inputs := map[string][]byte{"bad.apk": []byte("sample"), "done.apk": []byte("fixture")}
	for _, item := range []struct {
		line string
		code int
	}{
		{"OK", 2},
		{"Fixture FOUND", 1},
	} {
		data := []byte("/evidence/bad.apk: Permission denied ERROR\n/evidence/done.apk: " + item.line + "\n")
		rows, err := ParseCapturedOutput("clamav", data, inputs)
		if err != nil || len(rows) != 2 || rows[0].Status != "FAILED" || rows[1].Status != "COMPLETED" || clamAVExitCode(rows) != item.code {
			t.Fatalf("wrong ClamAV error coverage for %q: %+v, %v", item.line, rows, err)
		}
	}
}

func TestClamAVBytecodeTimeoutRetainsTerminalResultsAndMatches(t *testing.T) {
	inputs := map[string][]byte{"a.apk": []byte("inert a"), "b.apk": []byte("inert b")}
	const warning = "LibClamAV Warning: Bytecode run timed out in interpreter after 5055000 opcodes\n" +
		"LibClamAV Warning: Bytecode 'BC.Fixture' (id: 34) failed to run: Exceeded time limit\n"
	rows, err := ParseCapturedOutput("clamav", []byte(warning+"/evidence/a.apk: Fixture FOUND\n/evidence/b.apk: OK\n"), inputs)
	if err != nil || len(rows) != 2 || rows[0].Status != "PARTIAL" || rows[1].Status != "PARTIAL" ||
		!rows[0].BytecodeTimeout || len(rows[0].Matches) != 1 || clamAVExitCode(rows) != 1 {
		t.Fatalf("bytecode timeout discarded valid matches or hid incomplete coverage: %+v, %v", rows, err)
	}
	if _, err := ParseCapturedOutput("clamav", []byte(warning+"/evidence/a.apk: OK\n"), inputs); err == nil {
		t.Fatal("a timeout diagnostic cannot account for a missing artifact")
	}
}

func TestClamAVBytecodeTimeoutUsesVerifiedFileBoundary(t *testing.T) {
	inputs := map[string][]byte{"before": {1}, "limited": {2}, "after": {3}}
	const warning = "LibClamAV Warning: Bytecode 'BC.Fixture' (id: 34) failed to run: Exceeded time limit\n"
	const scan = "Scanning /evidence/before\n/evidence/before: OK\nScanning /evidence/limited\n" + warning +
		"/evidence/limited: OK\nScanning /evidence/after\n/evidence/after: OK\n"
	for _, test := range []struct {
		name, output string
		wantAll      bool
	}{
		{"framed", scan, false},
		{"outside a scan", warning + scan, true},
		{"missing boundary", strings.Replace(scan, "Scanning /evidence/after\n", "", 1), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			rows, err := ParseCapturedOutput("clamav", []byte(test.output), inputs)
			if err != nil || len(rows) != len(inputs) {
				t.Fatalf("invalid output: %v %v", rows, err)
			}
			for _, row := range rows {
				wantPartial := test.wantAll || row.Artifact == "limited"
				if row.BytecodeTimeout != wantPartial || (row.Status == "PARTIAL") != wantPartial {
					t.Fatalf("warning was misattributed: %+v", row)
				}
			}
		})
	}
	if _, err := ParseCapturedOutput("clamav", []byte("Scanning /evidence/unadmitted\n"+scan), inputs); err == nil {
		t.Fatal("a scan boundary outside the verified input set was accepted")
	}
}

func TestInterruptedClamAVRetainsCompletedFilesAndPartialMatches(t *testing.T) {
	inputs := map[string][]byte{
		"complete.apk": []byte("fixture"), "match.apk": []byte("inert match"),
		"unprocessed.apk": []byte("unprocessed"),
	}
	out := process.Result{
		Output: []byte("/evidence/complete.apk: OK\n/evidence/match.apk: Fixture FOUND\n/evidence/unprocessed.apk: OK"),
		Err:    context.DeadlineExceeded,
	}
	if !interruptedClamAV(out) {
		t.Fatal("deadline was not recognized as an interrupted scan")
	}
	for _, cancelled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		missing := "FAILED"
		if cancelled {
			cancel()
			missing = "NOT_RUN"
		}
		rows, err := parseInterruptedClamAV(ctx, out, capturedIdentities(inputs))
		cancel()
		if err != nil || len(rows) != 3 || rows[0].Status != "COMPLETED" || rows[1].Status != "PARTIAL" ||
			len(rows[1].Matches) != 1 || rows[1].Matches[0] != "Fixture" || rows[2].Status != missing {
			t.Fatalf("wrong accounting for interrupted scan: %+v, %v", rows, err)
		}
	}
	out.Output = append(out.Output, []byte("\n/evidence/unknown.apk: Fixture FOUND\n")...)
	if _, err := parseInterruptedClamAV(t.Context(), out, capturedIdentities(inputs)); err == nil {
		t.Fatal("an interruption cannot authorize a citation to an unknown file")
	}
}

func TestClamAVRetainsRowsAfterSandboxReportsSignalExit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("tests the Linux sandbox exit convention")
	}
	out := process.Result{Err: exec.Command("/bin/sh", "-c", "exit 137").Run(),
		Output: []byte("/evidence/a.apk: OK\n")}
	if !interruptedClamAV(out) {
		t.Fatal("a sandbox signal exit discarded complete scanner rows")
	}
	rows, err := parseInterruptedClamAV(t.Context(), out, capturedIdentities(map[string][]byte{
		"a.apk": []byte("completed"), "b.apk": []byte("pending"),
	}))
	if err != nil || len(rows) != 2 || rows[0].Status != "COMPLETED" || rows[1].Status != "FAILED" {
		t.Fatalf("wrong scanner result for a killed process: %+v, %v", rows, err)
	}
}

func TestYaraRetainsIndependentResultsAfterRejectedInput(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("requires the isolated Linux scanner")
	}
	for _, name := range []string{"/usr/bin/yara", "/usr/bin/bwrap", "/usr/bin/prlimit"} {
		if _, err := os.Stat(name); err != nil {
			if os.Getenv("GUARD_REQUIRE_NATIVE") == "1" {
				t.Fatal(err)
			}
			t.Skip("native components are unavailable")
		}
	}
	digest := func(name string) string {
		t.Helper()
		hash, err := integrity.Digest(name)
		if err != nil {
			t.Fatal(err)
		}
		return hash
	}
	rules := filepath.Join(t.TempDir(), "fixture.yar")
	if err := os.WriteFile(rules, []byte(`rule Fixture { strings: $a="GUARD_YARA_FIXTURE" condition: $a }`), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	profile := process.SandboxConfig{BubblewrapSHA256: digest("/usr/bin/bwrap"), PrlimitSHA256: digest("/usr/bin/prlimit")}
	config := CapturedConfig{Kind: "yara", ExecutableSHA256: digest("/usr/bin/yara"), RulesPath: rules, RulesSHA256: digest(rules),
		RulesFormat: "yar", Publisher: "Synthetic", Version: "fixture", License: "CC0-1.0", Expires: now.Add(time.Hour)}
	result := ScanCaptured(t.Context(), profile, config, map[string][]byte{
		"a.txt": []byte("GUARD_YARA_FIXTURE"), "b/rejected.txt": []byte("unused"), "c.txt": []byte("benign"),
	}, now)
	if result.Status != "PARTIAL" || len(result.Findings) != 1 || result.Findings[0].Artifact != "a.txt" || len(result.Artifacts) != 3 {
		t.Fatalf("independent YARA results lost: %+v", result)
	}
	if result.Artifacts[0].Status != "COMPLETED" || result.Artifacts[1].Status != "FAILED" || result.Artifacts[2].Status != "COMPLETED" {
		t.Fatal("YARA did not retain per-file outcomes")
	}
}

func TestExpiredNativeEnrollmentBlocked(t *testing.T) {
	now := time.Now()
	r := ScanCaptured(context.Background(), process.SandboxConfig{}, CapturedConfig{Kind: "yara", Publisher: "fixture", Version: "fixture", License: "CC0-1.0", Expires: now.Add(-time.Second)}, map[string][]byte{"a.txt": []byte("x")}, now)
	if r.Status != "BLOCKED" || len(r.Output) != 0 {
		t.Fatal("expired rules executed", r)
	}
}

func TestClamEmptyFileAccounting(t *testing.T) {
	inputs := map[string][]byte{"empty.bin": {}, "data.bin": []byte("content")}
	if _, err := ParseCapturedOutput("clamav", []byte("/evidence/empty.bin: Empty file\n/evidence/data.bin: OK\n"), inputs); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCapturedOutput("clamav", []byte("/evidence/empty.bin: OK\n/evidence/data.bin: Empty file\n"), inputs); err == nil {
		t.Fatal("nonempty input silently treated as empty")
	}
}

func TestClamAVExpandedRetryRetainsFindings(t *testing.T) {
	row := ArtifactScan{Artifact: "input", Status: "PARTIAL", Matches: []string{"Original", clamAVMaxScanSize}}
	if !needsExpandedClamAVScan(&row) || !needsExpandedClamAVScan(&ArtifactScan{ArchiveCoverage: &ArchiveCoverage{ExpansionLimitExceeded: true}}) ||
		needsExpandedClamAVScan(&ArtifactScan{ArchiveCoverage: &ArchiveCoverage{Status: "PARTIAL", LimitedMembers: 1}}) {
		t.Fatal("retry selection does not follow aggregate expansion coverage")
	}
	for _, tt := range []struct {
		name, output, status string
		interrupted          bool
		want                 []string
	}{
		{"complete", "/evidence/input: OK\n", "COMPLETED", false, []string{"Original"}},
		{"partial match", "/evidence/input: More FOUND\n/evidence/input: Unfinished FOUND", "PARTIAL", true, []string{"Original", clamAVMaxScanSize, "More"}},
		{"unrelated output", "/evidence/other: More FOUND\n", "PARTIAL", true, []string{"Original", clamAVMaxScanSize}},
		{"no terminal row", "", "PARTIAL", true, []string{"Original", clamAVMaxScanSize}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := row
			out := process.Result{Output: []byte(tt.output), Truncated: tt.interrupted}
			r := CapturedResult{Output: []string{"first"}}
			applyClamAVRetry(t.Context(), &r, &got, []byte("test"), out)
			if got.Status != tt.status || got.ExpandedArchive == tt.interrupted || strings.Join(got.Matches, ",") != strings.Join(tt.want, ",") || len(r.Output) != 2 || r.Output[1] != tt.output {
				t.Fatalf("lost or invented a finding on retry: %+v %+v", got, r)
			}
		})
	}
}

func TestClamAVContinuationPreservesFirstAttempt(t *testing.T) {
	inputs := map[string][]byte{"a": {1}, "b": {2}, "c": {3}, "d": {4}, "e": {5}}
	first := process.Result{Output: []byte("Scanning /evidence/a\n/evidence/a: OK\n/evidence/b: failed ERROR\nScanning /evidence/c\n/evidence/c: Synthetic FOUND\nScanning /evidence/d\n"), Err: process.ErrNativeScannerStalled}
	for _, tc := range []struct {
		label    string
		out      process.Result
		expected string
	}{
		{"normal", process.Result{Output: []byte("/evidence/e: OK\n")}, "COMPLETED"},
		{"foreign", process.Result{Output: []byte("/evidence/d: OK\n")}, "FAILED"},
		{"wrong exit", process.Result{Output: []byte("/evidence/e: Unexpected FOUND\n")}, "FAILED"},
		{"interrupted", process.Result{Output: []byte("/evidence/e: Second FOUND\npartial"), Err: process.ErrNativeScannerStalled}, "PARTIAL"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			rows, err := parseInterruptedClamAV(t.Context(), first, capturedIdentities(inputs))
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			r := CapturedResult{Output: []string{string(first.Output)}}
			resumeClamAVBatch(t.Context(), &r, rows, first, inputs, func(p map[string][]byte) process.Result {
				calls++
				if len(p) != 1 || !bytes.Equal(p["e"], inputs["e"]) {
					t.Fatal("unexpected rescan", p)
				}
				return tc.out
			})
			if calls != 1 || len(r.Output) != 2 || r.Output[0] != string(first.Output) || rows[0].Status != "COMPLETED" || rows[1].Status != "FAILED" || rows[2].Status != "PARTIAL" || len(rows[2].Matches) != 1 || rows[3].Status != "FAILED" || rows[4].Status != tc.expected {
				t.Fatalf("bad continuation %#v", rows)
			}
			if tc.expected == "PARTIAL" && len(rows[4].Matches) != 1 {
				t.Fatal("lost interrupted match")
			}
		})
	}
	rows, err := parseInterruptedClamAV(t.Context(), first, capturedIdentities(inputs))
	if err != nil {
		t.Fatal(err)
	}
	deny := func(map[string][]byte) process.Result { t.Fatal("unwanted retry"); return process.Result{} }
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	resumeClamAVBatch(ctx, &CapturedResult{}, rows, first, inputs, deny)
	first.Truncated = true
	resumeClamAVBatch(t.Context(), &CapturedResult{}, rows, first, inputs, deny)
}

func TestRetryIndividualFileLimit(t *testing.T) {
	if !needsExpandedClamAVScan(&ArtifactScan{Matches: []string{"Heuristics.Limits.Exceeded.MaxFileSize"}}) {
		t.Fatal("individual file size skip should use the isolated retry")
	}
}
