//go:build linux && amd64

package process

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/integrity"
)

func TestClamAVProgressRequiresACompleteAdmittedFileResult(t *testing.T) {
	var output bytes.Buffer
	progress := make(chan struct{}, 1)
	watch := &clamAVProgress{out: &output, expected: map[string][]byte{"fixture.apk": {}}, progress: progress}
	for _, chunk := range []string{
		"LibClamAV Warning: ongoing\n",
		"/evidence/unadmitted.apk: OK\n",
		"/evidence/fixture.apk: " + strings.Repeat("x", 1024) + " FOUND\n",
		"/evidence/fixture.apk: ",
	} {
		_, _ = watch.Write([]byte(chunk))
		if len(progress) != 0 {
			t.Fatal("incomplete or unrelated scanner output extended the batch")
		}
	}
	_, _ = watch.Write([]byte("OK\r\n"))
	if len(progress) != 1 || !strings.HasSuffix(output.String(), "/evidence/fixture.apk: OK\r\n") {
		t.Fatal("scanner progress lost a split result line or its original bytes")
	}
}

func TestClamAVBytecodeSharesExistingFileWindow(t *testing.T) {
	for _, tt := range []struct{ file, want int }{{120, 75}, {180, 135}, {313, 268}, {648, 360}} {
		if got := clamAVBytecodeSeconds(tt.file); got != tt.want || got+45 > tt.file {
			t.Fatalf("unexpected signature allowance for %d seconds: %d", tt.file, got)
		}
	}
}

func TestClamAVTimingFitsCompleteLargeAndMultiFileScans(t *testing.T) {
	file, cpu := clamAVScanTiming(NativeRequest{LargeAPK: true, APKSnapshot: &EvidenceArchive{size: 94 << 20}})
	if file <= 180 || cpu <= file {
		t.Fatalf("a large APK still faces the old timer or lacks setup time %d/%d", file, cpu)
	}
	file, cpu = clamAVScanTiming(NativeRequest{Artifacts: map[string][]byte{"a": {}, "b": {}, "c": {}}})
	if file != 120 || cpu < 3*file+60 {
		t.Fatalf("an ordinary batch cannot use its per-file scan time %d/%d", file, cpu)
	}
}

// TestNativeScanners uses inert markers to verify actual YARA and ClamAV inside the OS profile.
func TestNativeScanners(t *testing.T) {
	profile, _ := sandboxFixture(t)
	root := t.TempDir()
	sample := []byte("GUARD_NATIVE_SCANNER_FIXTURE")
	for _, kind := range []string{"yara", "clamav"} {
		t.Run(kind, func(t *testing.T) {
			binary := "/usr/bin/yara"
			format := "yar"
			rules := []byte(`rule guard_Native { strings: $a = "GUARD_NATIVE_SCANNER_FIXTURE" condition: $a }`)
			if kind == "clamav" {
				binary = "/usr/bin/clamscan"
				format = "hdb"
				rules = []byte(fmt.Sprintf("%x:%d:guard.Native\n", md5.Sum(sample), len(sample)))
			}
			binaryHash, e := integrity.Digest(binary)
			if e != nil {
				if os.Getenv("GUARD_REQUIRE_NATIVE") == "1" {
					t.Fatal(e)
				}
				t.Skip("native scanner not installed")
			}
			path := filepath.Join(root, "rules."+format)
			os.WriteFile(path, rules, 0600)
			sum := sha256.Sum256(rules)
			request := NativeRequest{Kind: kind, ExecutableSHA256: binaryHash, RulesPath: path, RulesSHA256: hex.EncodeToString(sum[:]), RulesFormat: format, Artifacts: map[string][]byte{"fixture.txt": sample}}
			result := RunNativeSandbox(context.Background(), profile, request)
			if result.Err != nil {
				exit, ok := result.Err.(*exec.ExitError)
				if !(kind == "clamav" && ok && exit.ExitCode() == 1) {
					t.Fatalf("scanner isolation failed: %v\n%s", result.Err, result.Output)
				}
			}
			if !strings.Contains(string(result.Output), "guard") {
				t.Fatal("native marker not detected:", string(result.Output))
			}
			benign := bytes.Clone(sample)
			benign[len(benign)-1] = 'X'
			request.Artifacts["fixture.txt"] = benign
			clean := RunNativeSandbox(t.Context(), profile, request)
			expected := ""
			if kind == "clamav" {
				expected = "/evidence/fixture.txt: OK"
			}
			if clean.Err != nil || clean.Truncated || strings.TrimSpace(string(clean.Output)) != expected {
				t.Fatal("same-length benign control did not complete without findings", clean.Err, string(clean.Output))
			}
			request.Artifacts["fixture.txt"] = sample
			request.RulesSHA256 = strings.Repeat("0", 64)
			if out := RunNativeSandbox(context.Background(), profile, request); out.Err == nil {
				t.Fatal("modified rules accepted")
			}
			request.RulesSHA256 = hex.EncodeToString(sum[:])
			request.ExecutableSHA256 = strings.Repeat("0", 64)
			if out := RunNativeSandbox(context.Background(), profile, request); out.Err == nil || len(out.Output) != 0 {
				t.Fatal("unreviewed scanner executable reached the worker", out.Err, string(out.Output))
			}
			request.ExecutableSHA256 = binaryHash
			if kind == "clamav" {
				second := []byte("GUARD_SECOND_DATABASE_FIXTURE")
				secondPath := filepath.Join(root, "second.hdb")
				secondRules := []byte(fmt.Sprintf("%x:%d:guard.Second\n", md5.Sum(second), len(second)))
				if err := os.WriteFile(secondPath, secondRules, 0600); err != nil {
					t.Fatal(err)
				}
				secondHash, _ := integrity.Digest(secondPath)
				request.AdditionalRules = []NativeRules{{Path: secondPath, SHA256: secondHash, Format: "hdb"}}
				request.Artifacts["second.txt"] = second
				out := RunNativeSandbox(context.Background(), profile, request)
				if !strings.Contains(string(out.Output), "guard.Second") || !strings.Contains(string(out.Output), "guard.Native") {
					t.Fatalf("combined database did not scan both markers: %v %s", out.Err, out.Output)
				}
				request.AdditionalRules[0].SHA256 = strings.Repeat("0", 64)
				if out := RunNativeSandbox(context.Background(), profile, request); out.Err == nil {
					t.Fatal("modified second database accepted")
				}
				request.AdditionalRules = nil
			}
			request.Artifacts = map[string][]byte{"../escape": sample}
			if out := RunNativeSandbox(context.Background(), profile, request); out.Err == nil {
				t.Fatal("unsafe artifact name accepted")
			}
		})
	}
}

// TestVendorClamDatabase is opt-in: no test downloads or silently substitutes signatures.
func TestVendorClamDatabase(t *testing.T) {
	path := os.Getenv("GUARD_TEST_CLAMAV_DATABASE")
	if path == "" {
		t.Skip("vendor database not explicitly provided")
	}
	profile, _ := sandboxFixture(t)
	binaryHash, err := integrity.Digest("/usr/bin/clamscan")
	if err != nil {
		t.Fatal(err)
	}
	rulesHash, err := integrity.Digest(path)
	if err != nil {
		t.Fatal(err)
	}
	request := NativeRequest{Kind: "clamav", ExecutableSHA256: binaryHash, RulesPath: path, RulesSHA256: rulesHash, RulesFormat: "cvd", Artifacts: map[string][]byte{"fixture.txt": []byte("guard inert vendor database compatibility test\n")}}
	if additional := os.Getenv("GUARD_TEST_CLAMAV_ADDITIONAL"); additional != "" {
		hash, err := integrity.Digest(additional)
		if err != nil {
			t.Fatal(err)
		}
		request.AdditionalRules = []NativeRules{{Path: additional, SHA256: hash, Format: "cvd"}}
	}
	out := RunNativeSandbox(context.Background(), profile, request)
	if out.Err != nil || out.Truncated || strings.TrimSpace(string(out.Output)) != "/evidence/fixture.txt: OK" {
		t.Fatalf("vendor database load/scan failed: %v %s", out.Err, out.Output)
	}
}

func TestClamAVExitGraceOnlyForEnrolledBytecode(t *testing.T) {
	r := NativeRequest{Kind: "clamav", ClamAVRuntime: "reviewed", RulesPath: "main.cvd", RulesFormat: "cvd", AdditionalRules: []NativeRules{{Path: "daily.cvd", Format: "cvd"}}}
	if clamAVExitGrace(r, 248) != 0 {
		t.Fatal("extra allowance without bytecode")
	}
	r.AdditionalRules = append(r.AdditionalRules, NativeRules{Path: "/reviewed/bytecode.cvd", Format: "cvd"})
	if clamAVExitGrace(r, 248) != 203 || clamAVExitGrace(r, 1100) != 360 {
		t.Fatal("worker reserve must be bounded by one interpreter call")
	}
	r.AdditionalRules = nil
	r.RulesPath = "bytecode.cvd"
	if clamAVExitGrace(r, 120) != 75 {
		t.Fatal("primary bytecode database lost its reserve")
	}
	r.ClamAVRuntime = ""
	if clamAVExitGrace(r, 120) != 0 {
		t.Fatal("unreviewed runtime")
	}
}

func TestLongClamAVTiming(t *testing.T) {
	req := NativeRequest{Kind: "clamav", ClamAVRuntime: "fixture", RulesPath: "bytecode.cvd", RulesFormat: "cvd", longClamAV: true, Artifacts: map[string][]byte{"a": {}, "b": {}}}
	file, cpu := clamAVScanTiming(req)
	extra := clamAVExitGrace(req, file)
	if file != 7200 || cpu < file*2+60 || extra != 3600 || int64(extra)*1000000 > 1<<32-1 {
		t.Fatalf("long profile: %d/%d/%d", file, cpu, extra)
	}
	req.RulesPath = "main.cvd"
	if clamAVExitGrace(req, file) != 0 {
		t.Fatal("bytecode allowance with no bytecode")
	}
	req.APKSnapshot = &EvidenceArchive{size: ClamAVMaxFileBytes}
	req.Artifacts = nil
	req.LargeAPK = true
	file, _ = clamAVScanTiming(req)
	req.longClamAV = false
	normal, _ := clamAVScanTiming(req)
	if file < normal {
		t.Fatal("long mode shortened a large file check")
	}
}

func TestClamAVLargeFileInterpreterConversion(t *testing.T) {
	req := NativeRequest{Kind: "clamav", ClamAVRuntime: "fixture", RulesPath: "main.cvd", RulesFormat: "cvd",
		AdditionalRules: []NativeRules{{Path: "bytecode.cvd", Format: "cvd"}}, longClamAV: true, LargeAPK: true}
	for _, snapshot := range []*EvidenceArchive{nil, {size: ClamAVMaxFileBytes}} {
		req.APKSnapshot = snapshot
		seconds, cpu := clamAVScanTiming(req)
		ms := clamAVBytecodeMillis(req, seconds)
		grace := clamAVExitGrace(req, seconds)
		if seconds != 10800 || cpu < seconds+60 || ms != 4294967 || uint64(ms)*1000 > 1<<32-1 || uint64(ms+1)*1000 <= 1<<32-1 || grace != 4295 {
			t.Fatalf("large profile %d/%d/%d/%d", seconds, cpu, ms, grace)
		}
	}
	req.longClamAV = false
	seconds, _ := clamAVScanTiming(req)
	if seconds >= 10800 || clamAVBytecodeMillis(req, seconds) != 360000 {
		t.Fatal("changed standard limits")
	}
	req.longClamAV = true
	req.AdditionalRules = nil
	if clamAVBytecodeMillis(req, 10800) != 0 || clamAVExitGrace(req, 10800) != 0 {
		t.Fatal("time for absent bytecode")
	}
}

func TestClamAVRetrySingleFile(t *testing.T) {
	req := NativeRequest{Kind: "clamav", ClamAVRuntime: "fixture", RulesPath: "bytecode.cvd", RulesFormat: "cvd", retryClamAV: true, Artifacts: map[string][]byte{"a": {}}}
	f, c := clamAVScanTiming(req)
	if f < 1200 || c < f || clamAVBytecodeMillis(req, f) != 900000 {
		t.Fatal(f, c, clamAVBytecodeMillis(req, f))
	}
	req.ClamAVRuntime = ""
	if clamAVBytecodeMillis(req, f) != 0 {
		t.Fatal("unexpected bytecode")
	}
	file, scan := ClamAVRetryProfile(300<<20, true)
	if file < 300<<20 || scan < 1800<<20 {
		t.Fatal(file, scan)
	}
}
