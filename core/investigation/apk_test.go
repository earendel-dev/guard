package investigation

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/guard"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func fixtureAPK() []byte { return buildAPKFixture(false) }

const wideAPKFixtureCount = 22
const apexAPKFixture = "/apex/com.android.permission/priv-app/Synthetic/base.apk"

func fixtureAPKSource() string {
	if os.Getenv("GUARD_OVERLAY_LIST") != "" {
		return "/product/overlay/Example.apk"
	}
	if os.Getenv("GUARD_APK_APEX_FIXTURE") == "1" {
		return apexAPKFixture
	}
	return "/data/app/com.example/base.apk"
}

func buildAPKFixture(malformedSibling bool) []byte {
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	file, _ := writer.Create("classes.dex")
	file.Write([]byte("dex\n035\x00GUARD_SYNTHETIC_DEX"))
	if malformedSibling {
		file, _ := writer.Create("classes2.dex")
		file.Write([]byte("malformed sibling with no DEX header"))
	}
	writer.Close()
	return buffer.Bytes()
}

func TestDeepAPKWithMalformedSiblingReplaysVerifiedDEX(t *testing.T) {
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
	t.Setenv("GUARD_APK_MALFORMED_SIBLING", "1")
	c := Config{ADB: self, ADBSHA256: hash, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	report, err := New(c).RunDeep(t.Context(), "FIXTURE", true, true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	casePath := filepath.Join(c.EvidenceRoot, report.CaseID)
	key := filepath.Join(c.KeyRoot, report.CaseID+".key")
	verify := func(opened *vault.Vault, current *model.Report) {
		t.Helper()
		raw, err := opened.ReadVerified("apk.inventory.json")
		var capture apkCapture
		if err != nil || json.Unmarshal(raw, &capture) != nil || capture.Complete || !capture.preservedAllAPKs() || len(capture.Files) != 2 || !capture.Files[0].DEXPartial {
			t.Fatalf("partial DEX coverage was not retained: %s %v", raw, err)
		}
		parent, child := capture.Files[0], capture.Files[1]
		data, err := opened.ReadVerified(parent.Artifact)
		if err != nil || !bytes.Equal(data, buildAPKFixture(true)) {
			t.Fatal("APK bytes changed", err)
		}
		data, err = opened.ReadVerified(child.Artifact)
		if err != nil || child.Parent != parent.Artifact || child.Member != "classes.dex" || !bytes.Equal(data, []byte("dex\n035\x00GUARD_SYNTHETIC_DEX")) {
			t.Fatal("verified DEX was lost or remapped to the wrong parent", err)
		}
		statuses := map[string]string{}
		for _, check := range current.Checks {
			statuses[check.ID] = check.Status
		}
		if statuses["apk-acquisition"] != "COMPLETED" || statuses["apk-dex-coverage"] != "PARTIAL" {
			t.Fatal("signed report conflated APK preservation and DEX coverage", statuses)
		}
	}
	first, err := vault.Open(casePath, key)
	if err != nil {
		t.Fatal(err)
	}
	verify(first, report)
	again, path, err := Reanalyze(t.Context(), c, casePath, key)
	if err != nil {
		t.Fatal(err)
	}
	second, err := vault.Open(path, filepath.Join(c.KeyRoot, again.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	verify(second, again)
}

func TestDDCaptureAccounting(t *testing.T) {
	for _, input := range []struct {
		data        []byte
		diagnostics string
		valid       bool
	}{
		{[]byte("abc"), "0+1 records in\n0+1 records out\n", true},
		{bytes.Repeat([]byte("x"), 65536), "1+0 records in\n1+0 records out\n65536 bytes copied, 0.1 s\n", true},
		{[]byte("abc"), "0+1 records in\n0+1 records out\n3 bytes transferred in 0.1 secs\n", true},
		{bytes.Repeat([]byte("x"), 65538), "1+2 records in\n1+2 records out\n65538 bytes transferred in 0.1 secs\n", true},
		{bytes.Repeat([]byte("x"), 65538), "1+2 records in\n1+2 records out\n", false},
		{[]byte("abc"), "", false},
		{[]byte("abc"), "head: not integer: c\n", false},
		{[]byte("abc"), "1+0 records in\n1+0 records out\n", false},
		{[]byte("abc"), "0+1 records in\n0+1 records out\n99 bytes copied\n", false},
		{[]byte("abc"), "0+1 records in\n0+1 records out\ndd: Permission denied\n", false},
	} {
		if validDDCapture(input.data, []byte(input.diagnostics)) != input.valid {
			t.Fatal("unexpected record accounting", input.diagnostics)
		}
	}
}

func TestAPKReadPlanPrioritizesReportedAppData(t *testing.T) {
	listing := strings.Join([]string{
		"package:/system/priv-app/First/First.apk=com.alpha.system installer=null",
		"package:/data/app/~~r=1/com.zulu.fixture-r=2/base.apk=com.zulu.fixture installer=org.store",
		"package:/data/app-private/com.bravo.fixture/base.apk=com.bravo.fixture",
		"package:com.charlie.legacy",
		"package:/data/app/unsafe/../base.apk=com.delta.unknown",
		"package:/data/app/com.echo.conflict/base.apk=com.echo.conflict",
		"package:/product/app/Conflicting/Conflicting.apk=com.echo.conflict",
		"package:/data/app/com.echo.conflict/base.apk=com.echo.conflict",
		"package:/vendor/app/Last/Last.apk=com.zulu.system",
		"package:" + apexAPKFixture + "=com.foxtrot.system",
		"package:/data/app/com.bravo.fixture/base.apk=com.bravo.fixture",
		"package:bad;input",
	}, "\r\n")
	plan, complete := planAPKReads("FIXTURE", listing)
	expected := []apkPackageRead{
		{"com.bravo.fixture", appDataAPK, ""},
		{"com.zulu.fixture", appDataAPK, ""},
		{"com.charlie.legacy", unknownAPKLocation, ""},
		{"com.delta.unknown", unknownAPKLocation, ""},
		{"com.echo.conflict", unknownAPKLocation, ""},
		{"com.alpha.system", systemAPK, ""},
		{"com.foxtrot.system", systemAPK, ""},
		{"com.zulu.system", systemAPK, ""},
	}
	if complete || !reflect.DeepEqual(plan, expected) {
		t.Fatalf("unexpected bounded APK read plan: %+v (complete=%v)", plan, complete)
	}
}

func TestDeepAPKPreservesPackageFromAPEX(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := broker.Digest(self)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GUARD_ADB_FIXTURE", "1")
	t.Setenv("GUARD_APK_APEX_FIXTURE", "1")
	t.Setenv("GUARD_APK_FALLBACK_FIXTURE", "1")
	root := t.TempDir()
	cfg := Config{ADB: self, ADBSHA256: digest, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	if runtimePath := os.Getenv("GUARD_TEST_MVT_RUNTIME"); runtimePath != "" {
		hash := func(path string) string {
			t.Helper()
			value, err := broker.Digest(path)
			if err != nil {
				t.Fatal(err)
			}
			return value
		}
		worker, err := filepath.Abs("../../modules/mvt_offline/analyze.py")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Python, err = filepath.EvalSymlinks("/usr/bin/python3")
		if err != nil {
			t.Fatal(err)
		}
		cfg.PythonSHA256 = hash(cfg.Python)
		cfg.PythonSandbox = &process.SandboxConfig{BubblewrapSHA256: hash("/usr/bin/bwrap"), PrlimitSHA256: hash("/usr/bin/prlimit")}
		version := os.Getenv("GUARD_TEST_MVT_VERSION")
		if version == "" {
			version = mvtNextVersion
		}
		cfg.MVT = &modules.MVTConfig{Script: worker, SHA256: hash(worker), Version: version, Runtime: process.PythonRuntime{Archive: runtimePath, SHA256: hash(runtimePath)}}
		cfg.IOC = syntheticIOC(t, filepath.Join(root, "ioc"))
	}
	report, err := New(cfg).RunDeep(t.Context(), "FIXTURE", true, true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := vault.Open(filepath.Join(cfg.EvidenceRoot, report.CaseID), filepath.Join(cfg.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := readAPKCapture(opened, "apk.inventory.json")
	if err != nil || len(result.Files) != 2 || result.Files[0].Source != apexAPKFixture || result.Files[1].Parent != result.Files[0].Artifact {
		t.Fatalf("missing APEX capture or derived DEX: %+v, %v", result, err)
	}
	data, err := opened.ReadVerified(result.Files[0].Artifact)
	if err != nil || !bytes.Equal(data, fixtureAPK()) {
		t.Fatal("APEX APK was not preserved byte-for-byte", err)
	}
	primary, primaryErr := opened.ReadVerified("packages.txt")
	fallback, fallbackErr := opened.ReadVerified("apk.package-fallback.txt")
	if primaryErr != nil || fallbackErr != nil || string(primary) != "Error: Unknown option: -i\n" || string(fallback) != "package:com.example\n" {
		t.Fatal("alternate package discovery overwrote or omitted an original read", primaryErr, fallbackErr)
	}
	checkMVTInput := func(v *vault.Vault) {
		t.Helper()
		if cfg.MVT == nil {
			return
		}
		var got modules.MVTResponse
		raw, err := v.ReadVerified("mvt.analysis.json")
		if err != nil || json.Unmarshal(raw, &got) != nil || got.Inputs["packages.json"] != apkFallbackArtifact ||
			got.PackageCoverage == nil || got.PackageCoverage.CapturedAPKFiles != 1 || got.PackageCoverage.ReportedInstallers != 0 {
			failure, _ := v.ReadVerified("mvt.failure.json")
			t.Fatalf("MVT dropped or misattributed the alternate package inventory: %v %s", err, failure)
		}
	}
	checkMVTInput(opened)
	replayed, path, err := Reanalyze(t.Context(), cfg, opened.Root, filepath.Join(cfg.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	derivative, err := vault.Open(path, filepath.Join(cfg.KeyRoot, replayed.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	replayFallback, err := derivative.ReadVerified(apkFallbackArtifact)
	if err != nil || !bytes.Equal(replayFallback, fallback) {
		t.Fatal("offline reanalysis lost the alternate original", err)
	}
	checkMVTInput(derivative)
}

func TestDeepAPKRetainsRecordLimitedTransportWithoutDerivation(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := broker.Digest(self)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GUARD_ADB_FIXTURE", "1")
	t.Setenv("GUARD_APK_RECORD_LIMIT_FIXTURE", "1")
	root := t.TempDir()
	cfg := Config{ADB: self, ADBSHA256: digest, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	report, err := New(cfg).RunDeep(t.Context(), "FIXTURE", true, true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := vault.Open(filepath.Join(cfg.EvidenceRoot, report.CaseID), filepath.Join(cfg.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := readAPKCapture(opened, "apk.inventory.json")
	if err != nil || result.Complete || len(result.Files) != 0 {
		t.Fatalf("incomplete APK became eligible for content analysis: %+v, %v", result, err)
	}
	data, dataErr := opened.ReadVerified("apk.0001.apk")
	diagnostics, diagnosticErr := opened.ReadVerified("apk.0001.dd.txt")
	if dataErr != nil || diagnosticErr != nil || !bytes.Equal(data, append(fixtureAPK(), make([]byte, 1024)...)) || !bytes.Contains(diagnostics, []byte("0+513 records in")) {
		t.Fatal("limited APK content or read accounting was lost", dataErr, diagnosticErr)
	}
	for _, check := range report.Checks {
		if check.ID == "apk-0001" && check.Status == "PARTIAL" && check.ReasonCode == "APK_READ_TRUNCATED" {
			return
		}
	}
	t.Fatal("the signed report omitted the APK transport limit")
}

func TestDeepAPKConsentPreservationAndReplay(t *testing.T) {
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
	c := Config{ADB: self, ADBSHA256: hash, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	service := New(c)
	if _, err := service.RunDeep(t.Context(), "FIXTURE", true, true, false, false); err == nil {
		t.Fatal("APK consent bypass")
	}
	if _, err := os.Stat(calls); !os.IsNotExist(err) {
		t.Fatal("ADB contacted without consent")
	}
	report, err := service.RunDeep(t.Context(), "FIXTURE", true, true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Acquisition.APKConsent {
		t.Fatal("APK consent provenance missing")
	}
	source := filepath.Join(c.EvidenceRoot, report.CaseID)
	key := filepath.Join(c.KeyRoot, report.CaseID+".key")
	opened, err := vault.Open(source, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := opened.ReadVerified("apk.inventory.json")
	if err != nil {
		t.Fatal(err)
	}
	var inventory apkCapture
	if err = json.Unmarshal(raw, &inventory); err != nil || len(inventory.Files) != 2 || !inventory.Complete {
		t.Fatal(string(raw), err)
	}
	accounted := false
	for _, check := range report.Checks {
		if check.ID == "apk-acquisition" {
			accounted = check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(raw)) &&
				strings.Contains(check.Reason, "1 of 1 packages yielded at least one complete APK") &&
				strings.Contains(check.Reason, "1 complete APKs and 1 eligible DEX files")
			break
		}
	}
	if !accounted {
		t.Fatal("signed report did not account for the preserved package")
	}
	assertAPKPackageCoverage(t, opened, report, "COMPLETE", "COMPLETED")
	summaryPath := filepath.Join(root, "summary.txt")
	choose := func() (string, error) { return summaryPath, nil }
	if _, err := service.ExportAISummaryUsing(t.Context(), "different-case", choose); err == nil {
		t.Fatal("export accepted a different case")
	}
	if _, err := service.ExportAISummaryUsing(t.Context(), report.CaseID, choose); err != nil {
		t.Fatal(err)
	}
	summary, err := os.ReadFile(summaryPath)
	if err != nil || !bytes.Contains(summary, []byte("apk-package-coverage: COMPLETED")) ||
		bytes.Contains(summary, []byte(report.CaseID)) || bytes.Contains(summary, []byte("com.example")) {
		t.Fatal("summary omitted coverage or exposed the case identity or package", err)
	}
	if _, err := service.ExportAISummaryUsing(t.Context(), report.CaseID, choose); err == nil {
		t.Fatal("summary export overwrote an existing file")
	}
	view, err := service.APKPackageCoverage(t.Context(), report.CaseID)
	if err != nil || view == nil || view.CaseID != report.CaseID || len(view.Inventory.Packages) != 1 ||
		view.Inventory.Packages[0].Status != "COMPLETE" {
		t.Fatalf("selected case did not expose verified APK coverage: %+v (%v)", view, err)
	}
	if view, err := service.APKPackageCoverage(t.Context(), "different-case"); err == nil || view != nil {
		t.Fatal("APK coverage was shown for a different case")
	}
	for _, file := range inventory.Files {
		data, err := opened.ReadVerified(file.Artifact)
		if err != nil {
			t.Fatal(err)
		}
		if file.Parent == "" && !bytes.Equal(data, fixtureAPK()) {
			t.Fatal("original APK changed")
		}
	}
	if _, err := vault.Verify(source); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	replay, path, err := Reanalyze(t.Context(), c, source, key)
	if err != nil || replay == nil {
		t.Fatal(err)
	}
	if _, err := vault.Verify(path); err != nil {
		t.Fatal(err)
	}
	replayCase, err := vault.Open(path, filepath.Join(c.KeyRoot, replay.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	assertAPKPackageCoverage(t, replayCase, replay, "COMPLETE", "COMPLETED")
	wantedCoverage, err := opened.ReadVerified(apkPackageCoverageArtifact)
	if err != nil {
		t.Fatal(err)
	}
	actualCoverage, err := replayCase.ReadVerified(apkPackageCoverageArtifact)
	if err != nil || !bytes.Equal(wantedCoverage, actualCoverage) {
		t.Fatal("offline reanalysis did not preserve the package coverage evidence", err)
	}
	after, _ := os.ReadFile(calls)
	if !bytes.Equal(before, after) {
		t.Fatal("offline replay contacted device")
	}
	if strings.Contains(string(after), "push") || strings.Contains(string(after), "install ") {
		t.Fatal("device write issued")
	}
	t.Setenv("GUARD_APK_READ_FAILURE", "1")
	partial, err := New(c).RunDeep(t.Context(), "FIXTURE", true, true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := vault.Open(filepath.Join(c.EvidenceRoot, partial.CaseID), filepath.Join(c.KeyRoot, partial.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := retained.ReadVerified("apk.0001.apk")
	if err != nil || !bytes.Equal(prefix, fixtureAPK()[:20]) {
		t.Fatal("failed-read prefix lost", err)
	}
	stderr, err := retained.ReadVerified("apk.0001.stderr.txt")
	if err != nil || string(stderr) != "synthetic disconnection" {
		t.Fatal("read diagnostics changed", err)
	}
	var readCode string
	for _, check := range partial.Checks {
		if check.ID == "apk-0001" {
			readCode = check.ReasonCode
		}
	}
	if readCode != "APK_READ_FAILED" {
		t.Fatal("signed report did not include the localized read outcome")
	}
	raw, err = retained.ReadVerified("apk.inventory.json")
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(raw, &inventory) != nil || inventory.Complete || len(inventory.Files) != 0 {
		t.Fatal("failed APK read became eligible", string(raw))
	}
	if _, err := vault.Verify(retained.Root); err != nil {
		t.Fatal(err)
	}
	assertAPKPackageCoverage(t, retained, partial, "NO_COMPLETE_APK", "FAILED")
}

func assertAPKPackageCoverage(t *testing.T, opened *vault.Vault, report *model.Report, status, read string) {
	t.Helper()
	raw, err := opened.ReadVerified(apkPackageCoverageArtifact)
	var coverage struct {
		Packages []apkPackageCoverage `json:"packages"`
	}
	if err != nil || json.Unmarshal(raw, &coverage) != nil || len(coverage.Packages) != 1 {
		t.Fatalf("signed package coverage unavailable: %v", err)
	}
	row := coverage.Packages[0]
	if row.Package == "" || row.PathCheck != "apk-paths-0000" || row.PathStatus != "COMPLETED" ||
		row.ReportedPaths == nil || *row.ReportedPaths != 1 || row.Reads["apk-0001"] != read || row.Status != status {
		t.Fatalf("wrong signed package coverage: %+v", row)
	}
	for _, check := range report.Checks {
		if check.ID == "apk-package-coverage" && check.Artifact == apkPackageCoverageArtifact &&
			check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(raw)) {
			return
		}
	}
	t.Fatal("report omitted package coverage or its digest")
}

func TestAPKPackageCoverageDistinguishesMissingSplits(t *testing.T) {
	parts := 3
	for _, tc := range []struct {
		row  apkPackageCoverage
		want string
	}{
		{apkPackageCoverage{PathStatus: "NOT_RUN"}, "UNASSESSED"},
		{apkPackageCoverage{PathStatus: "UNSUPPORTED", ReportedPaths: &parts}, "UNASSESSED"},
		{apkPackageCoverage{PathStatus: "COMPLETED", ReportedPaths: &parts, Reads: map[string]string{"apk-0001": "NOT_RUN"}, ReadLimit: 2}, "NO_COMPLETE_APK"},
		{apkPackageCoverage{PathStatus: "COMPLETED", ReportedPaths: &parts, Reads: map[string]string{"apk-0001": "COMPLETED", "apk-0002": "BLOCKED"}, ReadLimit: 1}, "PARTIAL"},
		{apkPackageCoverage{PathStatus: "COMPLETED", ReportedPaths: &parts, Reads: map[string]string{"apk-0001": "COMPLETED", "apk-0002": "COMPLETED", "apk-0003": "COMPLETED"}}, "COMPLETE"},
	} {
		tc.row.finish()
		if tc.row.Status != tc.want {
			t.Fatalf("coverage %s, want %s for %+v", tc.row.Status, tc.want, tc.row)
		}
	}
}

func TestAPKTamperingRetainsIntegrityStop(t *testing.T) {
	root := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	selfHash, err := broker.Digest(self)
	if err != nil {
		t.Fatal(err)
	}
	worker := filepath.Join(root, "worker.py")
	if err = os.WriteFile(worker, []byte("synthetic original worker"), 0600); err != nil {
		t.Fatal(err)
	}
	workerHash, err := broker.Digest(worker)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GUARD_ADB_FIXTURE", "1")
	t.Setenv("GUARD_APK_TAMPER_TARGET", worker)
	c := Config{ADB: self, ADBSHA256: selfHash, Python: self, PythonSHA256: selfHash, PostureScript: worker, PostureSHA256: workerHash, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	service := New(c)
	report, err := service.RunDeep(t.Context(), "FIXTURE", true, true, true, false)
	if !errors.Is(err, guard.ErrUntrusted) || report == nil || report.Host["trust"] != "TAMPERING_SUSPECTED" || service.State()["integrity_blocked"] != true {
		t.Fatal("APK-stage tampering failed open", err)
	}
	if _, err := vault.Verify(filepath.Join(c.EvidenceRoot, report.CaseID)); err != nil {
		t.Fatal(err)
	}
}

func TestRawDDTransportSeparation(t *testing.T) {
	payload := fixtureAPK()
	footer := []byte("0+1 records in\n0+1 records out\n" + strconv.Itoa(len(payload)) + " bytes copied, 0.1 s\n")
	stream := append(append([]byte(nil), payload...), footer...)
	actual, diagnostics, err := decodeDDStream(stream)
	if err != nil || !bytes.Equal(actual, payload) || !bytes.Equal(diagnostics, footer) {
		t.Fatal("raw transport changed file bytes", err)
	}
	if _, _, err := decodeDDStream(append(stream, byte('x'))); err == nil {
		t.Fatal("inconsistent footer accepted")
	}
	if _, _, err := decodeDDStream(payload); err == nil {
		t.Fatal("missing transport accounting accepted")
	}
	large := bytes.Repeat([]byte("x"), (32<<20)+1)
	bigFooter := []byte("512+1 records in\n512+1 records out\n" + strconv.Itoa(len(large)) + " bytes copied, 0.1 s\n")
	if _, _, err := decodeDDStream(append(large, bigFooter...)); !errors.Is(err, errAPKSize) {
		t.Fatal("oversized APK did not retain its explicit limit state", err)
	}
	short := bytes.Repeat([]byte("x"), 1024)
	for _, count := range []int{512, 513} {
		footer := fmt.Appendf(nil, "0+%d records in\n0+%d records out\n1024 bytes copied, 0.1 s\n", count, count)
		payload, diagnostics, err := decodeDDStream(append(bytes.Clone(short), footer...))
		if !bytes.Equal(payload, short) || !bytes.Equal(diagnostics, footer) {
			t.Fatal("transport did not preserve the bytes", err)
		}
		if (count == 512 && err != nil) || (count == 513 && !errors.Is(err, errAPKRecordLimit)) {
			t.Fatalf("unexpected completeness at %d records: %v", count, err)
		}
	}

}

func TestReplayRejectsForgedDEXLink(t *testing.T) {
	root := t.TempDir()
	v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put("copy.apk", fixtureAPK()); err != nil {
		t.Fatal(err)
	}
	wrong := bytes.Repeat([]byte("x"), len("dex\n035\x00GUARD_SYNTHETIC_DEX"))
	if err := v.Put("copy.dex", wrong); err != nil {
		t.Fatal(err)
	}
	capture := apkCapture{Schema: 1, Complete: true, Files: []apkFile{
		{Artifact: "original.apk", Package: "com.example", Size: v.Entries[0].Size, SHA256: v.Entries[0].SHA256},
		{Artifact: "derived.dex", Parent: "original.apk", Member: "classes.dex", Package: "com.example", Size: v.Entries[1].Size, SHA256: v.Entries[1].SHA256},
	}}
	raw, err := json.Marshal(capture)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put("copy.inventory.json", raw); err != nil {
		t.Fatal(err)
	}
	mapping := map[string]string{"original.apk": "copy.apk", "derived.dex": "copy.dex", "apk.inventory.json": "copy.inventory.json"}
	report := &model.Report{}
	if _, err := replayAPKs(t.Context(), v, report, mapping); err == nil {
		t.Fatal("consistent standalone hashes accepted a false APK-to-DEX derivation")
	}
	capture.Schema, capture.Files = apkCaptureSchema, capture.Files[:1]
	raw, err = json.Marshal(capture)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put("omitted-dex.inventory.json", raw); err != nil {
		t.Fatal(err)
	}
	mapping["apk.inventory.json"] = "omitted-dex.inventory.json"
	if _, err := replayAPKs(t.Context(), v, report, mapping); err == nil {
		t.Fatal("an omitted DEX member was accepted as complete coverage")
	}
}

func TestDeepAPKReadsBeyondFormerSessionByteBudget(t *testing.T) {
	if os.Getenv("GUARD_REQUIRE_WIDE_APK_FIXTURE") != "1" {
		t.Skip("requires a privately generated 616 MiB APK collection")
	}
	root := t.TempDir()
	file, err := os.Create(filepath.Join(root, "fixture.apk"))
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	member, err := writer.CreateHeader(&zip.FileHeader{Name: "asset.bin", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	for range 24 {
		if _, err = member.Write(make([]byte, 1<<20)); err != nil {
			t.Fatal(err)
		}
	}
	dexBytes := make([]byte, 4<<20)
	copy(dexBytes, "dex\n035\x00inert volume fixture")
	member, err = writer.CreateHeader(&zip.FileHeader{Name: "classes.dex", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = member.Write(dexBytes); err != nil {
		t.Fatal(err)
	}
	dexHash := fmt.Sprintf("%x", sha256.Sum256(dexBytes))
	if err = errors.Join(writer.Close(), file.Close()); err != nil {
		t.Fatal(err)
	}
	wantHash, err := broker.Digest(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := broker.Digest(self)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GUARD_ADB_FIXTURE", "1")
	t.Setenv("GUARD_APK_WIDE_FIXTURE", file.Name())
	c := Config{ADB: self, ADBSHA256: hash, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	report, err := New(c).RunDeep(t.Context(), "FIXTURE", true, true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(c.EvidenceRoot, report.CaseID)
	key := filepath.Join(c.KeyRoot, report.CaseID+".key")
	verify := func(currentPath, currentKey string) {
		t.Helper()
		v, err := vault.Open(currentPath, currentKey)
		if err != nil {
			t.Fatal(err)
		}
		capture, err := readAPKCapture(v, "apk.inventory.json")
		if err != nil || capture.Schema != apkCaptureSchema || !capture.Complete || len(capture.Files) != 2*wideAPKFixtureCount {
			t.Fatalf("APK session stopped early: %+v %v", capture, err)
		}
		var apkTotal, dexTotal int64
		for _, apk := range capture.Files {
			if apk.Parent != "" {
				if apk.SHA256 != dexHash || apk.Member != "classes.dex" {
					t.Fatal("wrong full DEX hash or member identity")
				}
				dexTotal += int64(apk.Size)
				continue
			}
			if apk.SHA256 != wantHash {
				t.Fatal("wrong entire APK hash or source identity")
			}
			apkTotal += int64(apk.Size)
		}
		if apkTotal <= 512<<20 || dexTotal <= 64<<20 {
			t.Fatal("fixture did not exceed the former transport, replay and DEX byte caps")
		}
	}
	verify(path, key)
	again, derivative, err := Reanalyze(t.Context(), c, path, key)
	if err != nil {
		t.Fatal(err)
	}
	verify(derivative, filepath.Join(c.KeyRoot, again.CaseID+".key"))
}

func TestAPKSignatureBatchesCoverMoreThanFormerSessionBudget(t *testing.T) {
	files := make([]apkSignatureInput, 7)
	for i := range files {
		files[i].size = 32 << 20
	}
	for _, want := range []int{2, 2, 2, 1} {
		batch, err := nextAPKSignatureBatch(files)
		if err != nil || len(batch) != want {
			t.Fatalf("unexpected batch after crossing former session limit: %d %v", len(batch), err)
		}
		files = files[len(batch):]
	}
	if len(files) != 0 {
		t.Fatal("signature work left eligible files unassessed")
	}
}

func TestReplayRecoversMissingDEXFromAuthenticatedAPK(t *testing.T) {
	root := t.TempDir()
	v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Put("copy.apk", fixtureAPK()); err != nil {
		t.Fatal(err)
	}
	complete := true
	c := apkCapture{Schema: apkCaptureSchema, PreservationComplete: &complete, Files: []apkFile{
		{Artifact: "source.apk", Package: "com.example", Size: v.Entries[0].Size, SHA256: v.Entries[0].SHA256, DEXPartial: true},
	}}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Put("original.json", raw); err != nil {
		t.Fatal(err)
	}
	got, err := replayAPKs(t.Context(), v, &model.Report{}, map[string]string{"source.apk": "copy.apk", "apk.inventory.json": "original.json"})
	if err != nil || !got.Complete || len(got.Files) != 2 || got.Files[0].DEXPartial || got.Files[1].Parent != "copy.apk" {
		t.Fatal(err, got)
	}
	data, err := v.ReadVerified(got.Files[1].Artifact)
	if err != nil || string(data) != "dex\n035\x00GUARD_SYNTHETIC_DEX" {
		t.Fatal("unexpected recovered member")
	}
	if original, err := v.ReadVerified("original.json"); err != nil || !bytes.Equal(raw, original) {
		t.Fatal("changed original")
	}
}

func TestOverlayPlanRejectsConflictingPackageRecords(t *testing.T) {
	const one = "package:/product/overlay/First.apk=com.example.fixture"
	for _, tc := range []struct{ listing, want string }{
		{one, "/product/overlay/First.apk"},
		{one + "\n" + one, "/product/overlay/First.apk"},
		{one + "\npackage:/vendor/overlay/Other.apk=com.example.fixture\n" + one, ""},
		{"package:com.example.fixture\n" + one, ""},
	} {
		plan, ok := planAPKReads("FIXTURE", tc.listing)
		if !ok || len(plan) != 1 || plan[0].overlay != tc.want {
			t.Errorf("overlay plan %+v", plan)
		}
	}
}

func TestDeepOverlayRequiresMatchingList(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := broker.Digest(self)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GUARD_ADB_FIXTURE", "1")
	for _, listed := range []string{"/product/overlay/Example.apk", "/vendor/overlay/Example.apk", "/system/app/Example.apk"} {
		root := t.TempDir()
		logPath := filepath.Join(root, "calls")
		t.Setenv("GUARD_FIXTURE_CALL_LOG", logPath)
		t.Setenv("GUARD_OVERLAY_LIST", listed)
		cfg := Config{ADB: self, ADBSHA256: hash, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
		report, err := New(cfg).RunDeep(t.Context(), "FIXTURE", true, true, true, false)
		if err != nil {
			t.Fatal(err)
		}
		calls, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		match := listed == fixtureAPKSource()
		if bytes.Contains(calls, []byte("exec-out dd")) != match {
			t.Fatal("unexpected overlay access", listed)
		}
		status := ""
		for _, c := range report.Checks {
			if c.ID == "apk-0001" {
				status = c.Status
			}
		}
		if match && status != "COMPLETED" || !match && status != "BLOCKED" {
			t.Fatal(listed, status)
		}
	}
}
