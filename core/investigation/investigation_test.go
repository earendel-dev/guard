package investigation

import (
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/guard"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/updates"
	"github.com/earendel-dev/guard/core/vault"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestMain turns this test executable into a fake ADB only inside fixture children.
func TestMain(m *testing.M) {
	if os.Getenv("GUARD_ADB_FIXTURE") == "1" && len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-test.") {
		args := strings.Join(os.Args[1:], " ")
		if path := os.Getenv("GUARD_FIXTURE_CALL_LOG"); path != "" {
			file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
			if err != nil {
				os.Exit(91)
			}
			fmt.Fprintln(file, args)
			file.Close()
		}
		switch {
		case args == "devices -l":
			fmt.Print("List of devices attached\nFIXTURE device model:Synthetic\n")
		case strings.HasSuffix(args, "shell getprop"):
			// Write the available prefix before causing a mutation. Inotify may
			// cancel this child immediately after the write to the watched file.
			// Emitting output afterward makes prefix-preservation tests racy.
			fmt.Print("[ro.product.model]: [Synthetic]\r\n[ro.boot.verifiedbootstate]: [green]\r\n")
			if path := os.Getenv("GUARD_TAMPER_TARGET"); path != "" {
				if err := os.WriteFile(path, []byte("synthetic replacement; never execute evidence"), 0600); err != nil {
					os.Exit(92)
				}
			}
		case strings.HasSuffix(args, "pm path com.example") && os.Getenv("GUARD_APK_WIDE_FIXTURE") != "":
			for index := 0; index < wideAPKFixtureCount; index++ {
				fmt.Printf("package:/data/app/com.example/part%d.apk\n", index)
			}
		case strings.HasSuffix(args, "pm path com.example"):
			fmt.Println("package:" + fixtureAPKSource())
		case strings.Contains(args, "exec-out dd if=/data/app/com.example/part") && os.Getenv("GUARD_APK_WIDE_FIXTURE") != "":
			apk, err := os.ReadFile(os.Getenv("GUARD_APK_WIDE_FIXTURE"))
			if err != nil {
				os.Exit(96)
			}
			os.Stdout.Write(apk)
			full, partial := len(apk)/65536, 0
			if len(apk)%65536 != 0 {
				partial = 1
			}
			fmt.Fprintf(os.Stdout, "%d+%d records in\n%d+%d records out\n%d bytes copied, 0.1 s\n", full, partial, full, partial, len(apk))
		case strings.Contains(args, "exec-out dd if="+fixtureAPKSource()+" bs=65536") && os.Getenv("GUARD_APK_LARGE_FIXTURE") != "":
			apk, err := os.ReadFile(os.Getenv("GUARD_APK_LARGE_FIXTURE"))
			if err != nil {
				os.Exit(96)
			}
			if strings.HasSuffix(args, " count=513") {
				apk = apk[:513*65536]
			} else if os.Getenv("GUARD_APK_LARGE_FIXTURE_CHANGED") == "1" {
				apk[50] ^= 1
			}
			os.Stdout.Write(apk)
			full, partial := len(apk)/65536, 0
			if len(apk)%65536 != 0 {
				partial = 1
			}
			fmt.Fprintf(os.Stdout, "%d+%d records in\n%d+%d records out\n%d bytes copied, 0.1 s\n", full, partial, full, partial, len(apk))
		case strings.HasSuffix(args, "exec-out dd if="+fixtureAPKSource()+" bs=65536 count=513"):
			if os.Getenv("GUARD_APK_READ_FAILURE") == "1" {
				os.Stdout.Write(fixtureAPK()[:20])
				os.Stderr.Write([]byte("synthetic disconnection"))
				os.Exit(3)
			}
			if target := os.Getenv("GUARD_APK_TAMPER_TARGET"); target != "" {
				if err := os.WriteFile(target, []byte("synthetic changed worker; never execute"), 0600); err != nil {
					os.Exit(92)
				}
			}
			apk := buildAPKFixture(os.Getenv("GUARD_APK_MALFORMED_SIBLING") == "1")
			partial := 1
			if os.Getenv("GUARD_APK_RECORD_LIMIT_FIXTURE") == "1" {
				apk = append(apk, make([]byte, 1024)...)
				partial = 513
			}
			os.Stdout.Write(apk)
			fmt.Fprintf(os.Stdout, "0+%d records in\n0+%d records out\n%d bytes copied, 0.1 s\n", partial, partial, len(apk))
		case strings.Contains(args, "settings list"):
			fmt.Print("package_verifier_enable=0\n")
		case strings.HasSuffix(args, "ps -A -o USER,PID,PPID,NAME"):
			fmt.Print("USER PID PPID NAME\nshell 123 1 synthetic\n")
		case strings.Contains(args, "vpn_management"):
			fmt.Print("Can't find service: vpn_management\n")
		case os.Getenv("GUARD_OVERLAY_LIST") != "" && strings.Contains(args, "pm list packages"):
			fmt.Println("package:" + os.Getenv("GUARD_OVERLAY_LIST") + "=com.example installer=null uid:10000")
		case os.Getenv("GUARD_ADB_INSTALL_SOURCE_FIXTURE") == "1" && strings.Contains(args, "pm list packages"):
			fmt.Print("package:/data/app/~~synthetic==/base.apk=com.example installer=com.store uid:10000\r\n")
		case os.Getenv("GUARD_ADB_INSTALL_SOURCE_FIXTURE") == "1" && strings.HasSuffix(args, "dumpsys package"):
			fmt.Print("Packages:\r\n  Package [com.example] (a123b):\r\n    appId=10000\r\n    installerPackageName=com.store\r\n    initiatingPackageName=com.initiator\r\n    packageSource=2\r\n    User 0: ceDataInode=42 installed=true hidden=false enabled=0\r\n")
		case strings.HasSuffix(args, "pm list packages -f -i -U") && os.Getenv("GUARD_APK_FALLBACK_FIXTURE") == "1":
			fmt.Print("Error: Unknown option: -i\n")
		case strings.Contains(args, "pm list packages"):
			fmt.Print("package:com.example\n")
		case strings.Contains(args, "enabled_accessibility_services"):
			settings := os.Getenv("GUARD_ADB_ACCESSIBILITY_FIXTURE")
			if settings == "" {
				settings = "null"
			}
			fmt.Println(settings)
		case os.Getenv("GUARD_ADB_COVERAGE_FIXTURE") == "1" && strings.HasSuffix(args, "dumpsys connectivity"):
			fmt.Print(" \r\n\t")
		case os.Getenv("GUARD_ADB_COVERAGE_FIXTURE") == "1" && strings.HasSuffix(args, "dumpsys package"):
			fmt.Print("Packages:\n  historical diagnostic: java.lang.SecurityException: synthetic\n")
		case os.Getenv("GUARD_ADB_COVERAGE_FIXTURE") == "1" && strings.HasSuffix(args, "get global adb_enabled"):
			fmt.Print("Exception occurred while executing 'get':\r\njava.lang.SecurityException: synthetic\r\n")
		case strings.HasSuffix(args, "get global adb_enabled"):
			fmt.Print("1\r\n")
		default:
			fmt.Print("fixture data\n")
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestADBOnlySessionReportsMissingAnalyzerWithoutIntegrityStop(t *testing.T) {
	root := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := broker.Digest(self)
	if err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(root, "calls")
	t.Setenv("GUARD_ADB_FIXTURE", "1")
	t.Setenv("GUARD_FIXTURE_CALL_LOG", calls)
	t.Setenv("GUARD_ADB_COVERAGE_FIXTURE", "1")
	c := Config{ADB: self, ADBSHA256: hash, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	partial := c
	partial.Python = self
	if _, err = New(partial).Run(t.Context(), "FIXTURE", true, false); err == nil || !strings.Contains(err.Error(), "Python enrollment") {
		t.Fatalf("incomplete enrollment was not rejected explicitly: %v", err)
	}
	if _, err = os.Stat(calls); !os.IsNotExist(err) {
		t.Fatal("incomplete enrollment contacted ADB", err)
	}
	s := New(c)
	report, err := s.Run(t.Context(), "FIXTURE", true, false)
	if err != nil || report.Conclusion != "INCONCLUSIVE" || s.State()["integrity_blocked"] == true {
		t.Fatalf("ADB-only session did not finish with limited coverage: %v", err)
	}
	if report.Acquisition == nil || report.Acquisition.Method != "ADB_READ_ONLY" || !report.Acquisition.ReadOnlyConsent || report.Acquisition.SideEffects == "" {
		t.Fatal("read-only acquisition provenance is incomplete", report.Acquisition)
	}
	opened, err := vault.Open(filepath.Join(c.EvidenceRoot, report.CaseID), filepath.Join(c.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	expectedOutputs := map[string]string{
		"network":     " \r\n\t",
		"permissions": "Packages:\n  historical diagnostic: java.lang.SecurityException: synthetic\n",
		"security":    "Exception occurred while executing 'get':\r\njava.lang.SecurityException: synthetic\r\n",
	}
	checks := make(map[string]string)
	for _, check := range report.Checks {
		checks[check.ID] = check.Status
		expectedOutput, coverageFixture := expectedOutputs[check.ID]
		if coverageFixture || check.ID == "properties" || check.ID == "vpn" {
			original, err := opened.ReadVerified(check.Artifact)
			expected := fmt.Sprintf("%x", sha256.Sum256(original))
			if err != nil || check.ArtifactSHA256 != expected || check.Started == nil || check.Finished == nil || check.Finished.Before(*check.Started) {
				t.Fatalf("acquisition check lost evidence or timing: %+v, %v", check, err)
			}
			if coverageFixture && string(original) != expectedOutput {
				t.Fatalf("captured bytes changed for %s: %q", check.ID, original)
			}
		}
	}
	if checks["android-posture"] != "NOT_RUN" || checks["python-isolation"] != "NOT_RUN" || checks["runtime-file-integrity"] != "COMPLETED" || checks["properties"] != "COMPLETED" || checks["vpn"] != "NOT_AVAILABLE" {
		t.Fatal("ADB-only report did not disclose the analyzer gap", checks)
	}
	if checks["network"] != "INCONCLUSIVE" || checks["permissions"] != "COMPLETED" || checks["security"] != "NOT_AVAILABLE" || checks["accessibility"] != "COMPLETED" {
		t.Fatal("ADB read states did not distinguish empty, substantive, unavailable and explicit null responses", checks)
	}
	if err = s.Export(filepath.Join(root, "adb-only.zip")); err != nil {
		t.Fatal("limited-scope case could not be exported", err)
	}
}

func TestADBReadClassificationKeepsResultFailures(t *testing.T) {
	for _, row := range []struct {
		name   string
		result process.Result
		want   string
	}{
		{"empty", process.Result{}, "INCONCLUSIVE"},
		{"explicit refusal", process.Result{Output: []byte("Permission Denial: synthetic\n")}, "NOT_AVAILABLE"},
		{"truncated", process.Result{Output: []byte("Can't find service: prefix"), Truncated: true}, "PARTIAL"},
		{"failed", process.Result{Err: context.DeadlineExceeded}, "FAILED"},
		{"failed and truncated", process.Result{Output: []byte("Can't find service: prefix"), Err: context.DeadlineExceeded, Truncated: true}, "FAILED"},
	} {
		t.Run(row.name, func(t *testing.T) {
			status, reason := classifyADBRead(row.result)
			if status != row.want || reason == "" {
				t.Fatalf("got %s (%s), want %s", status, reason, row.want)
			}
		})
	}
}

// TestSyntheticEndToEnd exercises the real broker, subprocess, vault and export together.
func TestSyntheticEndToEnd(t *testing.T) {
	python := os.Getenv("GUARD_TEST_PYTHON")
	if python == "" && runtime.GOOS == "windows" {
		if output, err := exec.Command("py", "-3", "-c", "import sys; print(sys.executable)").Output(); err == nil {
			python = strings.TrimSpace(string(output))
		}
	}
	if python == "" {
		python, _ = exec.LookPath("python3")
	}
	if python == "" {
		t.Skip("Python interpreter not available")
	}
	python, _ = filepath.Abs(python)
	python, _ = filepath.EvalSymlinks(python)
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	exeHash, _ := broker.Digest(exe)
	pythonHash, e := broker.Digest(python)
	if e != nil {
		t.Fatal(e)
	}
	script, _ := filepath.Abs("../../modules/android_posture/analyze.py")
	scriptHash, e := broker.Digest(script)
	if e != nil {
		t.Fatal(e)
	}
	root := t.TempDir()
	config := Config{ADB: exe, ADBSHA256: exeHash, Python: python, PythonSHA256: pythonHash, PostureScript: script, PostureSHA256: scriptHash, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	if os.Getenv("GUARD_REQUIRE_SANDBOX") == "1" {
		b, err := broker.Digest("/usr/bin/bwrap")
		if err != nil {
			t.Fatal(err)
		}
		p, err := broker.Digest("/usr/bin/prlimit")
		if err != nil {
			t.Fatal(err)
		}
		config.PythonSandbox = &process.SandboxConfig{BubblewrapSHA256: b, PrlimitSHA256: p}
		config.IOC = syntheticIOC(t, filepath.Join(root, "ioc-store"))
		if runtimePath := os.Getenv("GUARD_TEST_MVT_RUNTIME"); runtimePath != "" {
			archiveHash, err := broker.Digest(runtimePath)
			if err != nil {
				t.Fatal(err)
			}
			worker, _ := filepath.Abs("../../modules/mvt_offline/analyze.py")
			workerHash, err := broker.Digest(worker)
			if err != nil {
				t.Fatal(err)
			}
			version := os.Getenv("GUARD_TEST_MVT_VERSION")
			if version == "" {
				version = mvtNextVersion
			}
			config.MVT = &modules.MVTConfig{Script: worker, SHA256: workerHash, Version: version, Runtime: process.PythonRuntime{Archive: runtimePath, SHA256: archiveHash}}
		}
		if os.Getenv("GUARD_REQUIRE_NATIVE") == "1" {
			for _, kind := range []string{"yara", "clamav"} {
				binary, format, rules := "/usr/bin/yara", "yar", []byte(`rule guard_Fixture { strings: $a = "package:com.example" condition: $a }`)
				if kind == "clamav" {
					binary, format = "/usr/bin/clamscan", "hdb"
					sample := []byte("package:com.example\n")
					rules = []byte(fmt.Sprintf("%x:%d:guard.Fixture\n", md5.Sum(sample), len(sample)))
				}
				hash, err := broker.Digest(binary)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(root, "fixture."+format)
				if err = os.WriteFile(path, rules, 0600); err != nil {
					t.Fatal(err)
				}
				rulesHash, _ := broker.Digest(path)
				config.NativeEngines = append(config.NativeEngines, engines.CapturedConfig{Kind: kind, ExecutableSHA256: hash, RulesPath: path, RulesSHA256: rulesHash, RulesFormat: format, Publisher: "guard inert tests", Version: "fixture-1", License: "CC0-1.0", Expires: time.Now().Add(time.Hour)})
			}
		}
	}
	s := New(config)
	t.Setenv("GUARD_ADB_FIXTURE", "1")
	t.Setenv("GUARD_ADB_ACCESSIBILITY_FIXTURE", "com.example/.FixtureService:com.example.extra/.OtherService")
	if _, e = s.Run(context.Background(), "FIXTURE", false, false); e == nil {
		t.Fatal("unconsented session accepted")
	}
	if _, e = s.Run(context.Background(), "OTHER", true, false); e == nil {
		t.Fatal("wrong device accepted")
	}
	r, e := s.Run(context.Background(), "FIXTURE", true, true)
	if e != nil {
		t.Fatal(e)
	}
	if r.Device["model"] != "Synthetic" || r.Conclusion != "INCONCLUSIVE" || !r.HighRisk {
		if fixture, e := vault.Open(s.casePath, filepath.Join(root, "keys", r.CaseID+".key")); e == nil {
			for _, name := range []string{"posture.failure.json", "ioc.failure.json"} {
				if detail, e := fixture.Read(name); e == nil {
					t.Logf("Synthetic worker diagnostic %s: %s", name, detail)
				}
			}
		}
		data, _ := json.Marshal(r)
		t.Fatal(string(data))
	}
	settingsChecks := map[string]model.Check{}
	for _, check := range r.Checks {
		settingsChecks[check.ID] = check
	}
	for _, expected := range []struct{ id, artifact, value string }{
		{"android-accessibility-setting", "accessibility.txt", "2 distinct"},
		{"android-usb-debugging-setting", "security.txt", "adb_enabled=1"},
	} {
		check := settingsChecks[expected.id]
		if check.Status != "COMPLETED" || check.Tool != "android-posture/0.3.0" || check.Artifact != expected.artifact ||
			check.ArtifactSHA256 == "" || !strings.Contains(check.Reason, expected.value) {
			t.Fatalf("posture setting lost original citation or scope: %+v", check)
		}
	}
	if config.PythonSandbox != nil {
		isolated := false
		for _, check := range r.Checks {
			if check.ID == "python-isolation" && check.Status == "COMPLETED" {
				isolated = true
			}
		}
		if !isolated {
			t.Fatal("session did not use required OS sandbox")
		}
		// The signed MVT fixture adds one app:id indicator for the same
		// package. It has its own IOC citation and a separate MVT observation.
		packageMatches, mvtCount := 1, 0
		if config.MVT != nil {
			packageMatches, mvtCount = 2, 1
		}
		if len(r.Findings) != 1+packageMatches+len(config.NativeEngines)+mvtCount || r.Findings[0].Artifact != "accessibility.txt" {
			t.Fatal("signed synthetic IOC not correlated with captured evidence", r.Findings)
		}
		fixture, err := vault.Open(s.casePath, filepath.Join(root, "keys", r.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		for i, finding := range r.Findings {
			original, err := fixture.ReadVerified(finding.Artifact)
			if err != nil {
				t.Fatal(err)
			}
			a := finding.Assessment
			want := model.UncorroboratedAnomaly
			packageMatch := i > 0 && i <= packageMatches
			if packageMatch {
				pattern := []string{"android-app:package_name", "app:id"}[i-1]
				if finding.Artifact != "packages.txt" || !strings.Contains(finding.Detail, pattern+" = com.example.") {
					t.Fatalf("missing typed package evidence: %+v", finding)
				}
				want = model.ConfirmedIndicatorMatch
			}
			if a == nil || a.Classification != want || a.ArtifactSHA256 != fmt.Sprintf("%x", sha256.Sum256(original)) || (i != 0 && a.SourceVersion == "") || a.AcquiredAt == nil {
				t.Fatalf("finding lost its classification or artifact binding: %+v", a)
			}
			if packageMatch {
				related := a.Corroboration
				if related == nil || related.Relation != model.AccessibilityPackageReference || related.Artifact != "accessibility.txt" ||
					related.ArtifactSHA256 != settingsChecks["accessibility"].ArtifactSHA256 ||
					related.AcquiredAt == nil || !related.AcquiredAt.Equal(*settingsChecks["accessibility"].Finished) {
					t.Fatalf("IOC context lost its separately signed setting citation: %+v", related)
				}
			} else if a.Corroboration != nil {
				t.Fatal("non-IOC observation inherited this matcher relationship")
			}
			if _, err = fixture.ReadVerified(a.AnalysisArtifact); err != nil {
				t.Fatal("finding has no verified analysis artifact", err)
			}
		}
		if config.MVT != nil {
			ok := false
			for _, check := range r.Checks {
				if check.ID == "mvt" && check.Status == "PARTIAL" && check.Artifact == "mvt.analysis.json" {
					ok = true
				}
			}
			if !ok {
				fixture, _ := vault.Open(s.casePath, filepath.Join(root, "keys", r.CaseID+".key"))
				if fixture != nil {
					data, _ := fixture.Read("mvt.failure.json")
					t.Log(string(data))
				}
				t.Fatal("real MVT session did not preserve actual results", r.Checks)
			}
		}
		for _, engine := range config.NativeEngines {
			ok := false
			for _, check := range r.Checks {
				if check.ID == engine.Kind && check.Status == "PARTIAL" && check.Artifact == engine.Kind+".analysis.json" {
					ok = true
				}
			}
			if !ok {
				t.Fatal("native scan missing or unavailable VPN artifact concealed", r.Checks)
			}
			fixture, err := vault.Open(s.casePath, filepath.Join(root, "keys", r.CaseID+".key"))
			if err != nil {
				t.Fatal(err)
			}
			data, err := fixture.Read(engine.Kind + ".analysis.json")
			if err != nil {
				t.Fatal(err)
			}
			var scan engines.CapturedResult
			if err = json.Unmarshal(data, &scan); err != nil || scan.Status != "COMPLETED" || len(scan.Findings) != 1 || scan.Findings[0].Artifact != "packages.txt" {
				t.Fatal("native result not preserved", string(data), err)
			}
		}
	}
	if _, e = vault.Verify(s.casePath); e != nil {
		t.Fatal(e)
	}
	if e = s.Export(filepath.Join(root, "complete.zip")); e != nil {
		t.Fatal(e)
	}
	if len(config.NativeEngines) > 0 {
		replayConfig := config
		replayConfig.ADB = "MUST_NOT_EXECUTE_ADB_DURING_REPLAY"
		replayConfig.EvidenceRoot = filepath.Join(root, "reanalysis")
		replayed, path, err := Reanalyze(context.Background(), replayConfig, s.casePath, filepath.Join(root, "keys", r.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		if len(replayed.Findings) != len(r.Findings) || replayed.Conclusion != "INCONCLUSIVE" {
			t.Fatal("real native/IOC offline replay failed", replayed)
		}
		for i, original := range r.Findings {
			if strings.HasPrefix(original.ID, "ioc-") {
				again := replayed.Findings[i]
				if again.ID != original.ID || again.Artifact != original.Artifact || again.Detail != original.Detail || again.Assessment == nil || again.Assessment.ArtifactSHA256 != original.Assessment.ArtifactSHA256 {
					t.Fatalf("replay changed IOC identity or cited bytes: %+v", again)
				}
			}
		}
		related := replayed.Findings[1].Assessment.Corroboration
		if related == nil || related.AcquiredAt == nil || !related.AcquiredAt.Equal(*settingsChecks["accessibility"].Finished) {
			t.Fatal("replay failed to retain the corroborating observation's historical acquisition time")
		}
		replayChecks := make(map[string]model.Check)
		for _, check := range replayed.Checks {
			replayChecks[check.ID] = check
		}
		oldSecurity, replaySecurity := settingsChecks["security"], replayChecks["security"]
		if replayChecks["android-posture"].Status != "COMPLETED" || replayChecks["python-isolation"].Status != "COMPLETED" ||
			replayChecks["android-usb-debugging-setting"].ArtifactSHA256 != oldSecurity.ArtifactSHA256 ||
			oldSecurity.Finished == nil || replaySecurity.Finished == nil || !replaySecurity.Finished.Equal(*oldSecurity.Finished) {
			t.Fatal("saved posture replay lost isolation or the original data and time citation", replayChecks)
		}
		derived, err := vault.Open(path, filepath.Join(root, "keys", replayed.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		postureData, err := derived.ReadVerified("posture.json")
		var posture modules.Response
		if err != nil || json.Unmarshal(postureData, &posture) != nil || posture.Settings == nil || posture.Settings.USBDebugging.State != "ENABLED" {
			t.Fatalf("reanalysis did not store the fresh posture result: %v", err)
		}
		integrityData, err := derived.ReadVerified("runtime.integrity.json")
		var integrityRecord guard.Snapshot
		if err != nil || json.Unmarshal(integrityData, &integrityRecord) != nil {
			t.Fatalf("invalid replay integrity record: %v", err)
		}
		var monitored bool
		for _, row := range integrityRecord.Observations {
			monitored = monitored || row.Path == config.PostureScript && row.ExpectedSHA256 == config.PostureSHA256
		}
		if !monitored {
			t.Fatal("posture script missing from runtime monitor")
		}
		if err = vault.Export(path, filepath.Join(root, "reanalysis-complete.zip")); err != nil {
			t.Fatal(err)
		}
	}
	if s.State()["running"] != false {
		t.Fatal("stuck running")
	}
	s.Cancel()
	// A previously cancelled context still creates an honest preserved partial case.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = s.Run(ctx, "FIXTURE", true, false); e == nil {
		t.Fatal("cancelled discovery unexpectedly succeeded")
	}
}

// syntheticIOC enrolls a signed fixture; it is never used against real devices.
func syntheticIOC(t *testing.T, root string) *IOCConfig {
	t.Helper()
	bundle := json.RawMessage(`{"type":"bundle","objects":[{"type":"indicator","id":"synthetic-indicator","pattern":"[android-app:package_name = 'com.example']"}]}`)
	if os.Getenv("GUARD_TEST_MVT_RUNTIME") != "" {
		bundle = json.RawMessage(`{"type":"bundle","id":"bundle--ccfdb201-aad2-46a0-9a11-7667e7997c42","objects":[{"type":"indicator","id":"synthetic-indicator","pattern":"[android-app:package_name = 'com.example']"},{"type":"indicator","spec_version":"2.1","id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c42","created":"2026-11-27T00:00:00Z","modified":"2026-11-27T00:00:00Z","valid_from":"2026-11-27T00:00:00Z","name":"Synthetic","pattern_type":"stix","pattern":"[app:id = 'com.example']"}]}`)
	}
	return syntheticIOCWithBundle(t, root, bundle)
}

func syntheticIOCWithBundle(t *testing.T, root string, bundle json.RawMessage) *IOCConfig {
	t.Helper()
	return syntheticIOCWithBundleUpdatedAt(t, root, bundle, time.Now().UTC())
}

func syntheticIOCWithBundleUpdatedAt(t *testing.T, root string, bundle json.RawMessage, updated time.Time) *IOCConfig {
	t.Helper()
	now := time.Now().UTC()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	hash := sha256.Sum256(bundle)
	pack := database.IOCPackage{Schema: 1, Source: database.Source{ID: "synthetic-iocs", Publisher: "guard test fixtures", Version: "fixture-1", License: "CC0-1.0", SHA256: hex.EncodeToString(hash[:]), Updated: updated}, Bundle: bundle}
	payload, _ := json.Marshal(pack)
	payloadHash := sha256.Sum256(payload)
	metadata, _ := json.Marshal(updates.Metadata{Schema: 1, Sequence: 1, Expires: now.Add(time.Hour), SHA256: hex.EncodeToString(payloadHash[:]), License: "CC0-1.0", Component: "synthetic-iocs"})
	store, e := updates.OpenStore(context.Background(), root, map[string]ed25519.PublicKey{"synthetic-iocs": pub})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = store.Install(context.Background(), "synthetic-iocs", metadata, payload, ed25519.Sign(key, metadata), now); e != nil {
		t.Fatal(e)
	}
	script, _ := filepath.Abs("../../modules/ioc/analyze.py")
	scriptHash, e := broker.Digest(script)
	if e != nil {
		t.Fatal(e)
	}
	return &IOCConfig{Database: database.RegistryEntry{Component: "synthetic-iocs", Publisher: "guard test fixtures", PublicKey: base64.StdEncoding.EncodeToString(pub), StoreRoot: root, AgingHours: 12, StaleHours: 24, ExpiryHours: 48}, Script: script, SHA256: scriptHash}
}

func TestExtendedConsentAndPreservation(t *testing.T) {
	root := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := broker.Digest(self)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GUARD_ADB_FIXTURE", "1")
	calls := filepath.Join(root, "calls")
	t.Setenv("GUARD_FIXTURE_CALL_LOG", calls)
	config := Config{ADB: self, ADBSHA256: hash, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	service := New(config)
	if _, err := service.RunExtended(t.Context(), "FIXTURE", true, false, false); err == nil {
		t.Fatal("missing extended consent accepted")
	}
	if _, err := os.Stat(calls); !os.IsNotExist(err) {
		t.Fatal("device contacted without consent")
	}
	report, err := service.RunExtended(t.Context(), "FIXTURE", true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Acquisition.ExtendedConsent || report.Acquisition.Method != "ADB_READ_ONLY_V2" {
		t.Fatal("consent provenance missing")
	}
	opened, err := vault.Open(filepath.Join(config.EvidenceRoot, report.CaseID), filepath.Join(config.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"settings-global", "settings-secure", "settings-system", "processes", "logcat", "logcat-crash"} {
		if _, err := opened.ReadVerified(name + ".txt"); err != nil {
			t.Fatal(name, err)
		}
	}
	if _, err := vault.Verify(opened.Root); err != nil {
		t.Fatal(err)
	}
}
