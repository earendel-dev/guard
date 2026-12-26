//go:build linux && amd64

package investigation

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/scheduler"
	"github.com/earendel-dev/guard/core/vault"
)

func TestNativeCancellationAccountsForRemainingFiles(t *testing.T) {
	root := t.TempDir()
	v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	log, err := v.NewAuditLog()
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	if err := v.Put("remaining.apk", []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	digest := v.Entries[0].SHA256
	if err := os.Remove(filepath.Join(v.Root, "remaining.apk.sealed")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	report := &model.Report{}
	cfg := Config{NativeEngines: []engines.CapturedConfig{{Kind: "clamav"}}}
	if err := analyzeNativeBatches(ctx, cfg, report, v, log, []string{"remaining.apk"}, true, "", nil, nil); err != nil {
		t.Fatal(err)
	}
	result, err := v.ReadVerified("native.clamav.inventory.json")
	var rows []importedScan
	if err != nil || json.Unmarshal(result, &rows) != nil || len(rows) != 1 || rows[0].Status != "NOT_RUN" || rows[0].ArtifactSHA256 != digest {
		t.Fatal("cancelled scanner failed to account for the original input", err)
	}
	if report.Checks[1].ID != "clamav" || report.Checks[1].Status != "NOT_RUN" {
		t.Fatal("cancelled scanner reported another status")
	}
}

func syntheticDEXScanConfig(t *testing.T, root string) Config {
	t.Helper()
	runtime := os.Getenv("GUARD_TEST_YARAX_RUNTIME")
	if runtime == "" {
		if os.Getenv("GUARD_REQUIRE_YARAX") == "1" {
			t.Fatal("required YARA-X runtime missing")
		}
		t.Skip("reviewed optional YARA-X runtime required")
	}
	hash := func(path string) string {
		value, err := integrity.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	rules := filepath.Join(root, "rules.yar")
	if err := os.WriteFile(rules, []byte(`rule SyntheticDEX {strings:$a="GUARD_SYNTHETIC_DEX" condition:uint32(0)==0x0a786564 and $a}`), 0600); err != nil {
		t.Fatal(err)
	}
	signatures := filepath.Join(root, "synthetic.ndb")
	if err := os.WriteFile(signatures, []byte("GuardSyntheticDEX:0:0:"+hex.EncodeToString([]byte("dex\n035\x00GUARD_SYNTHETIC_DEX"))+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	python, _ := filepath.EvalSymlinks("/usr/bin/python3")
	script, _ := filepath.Abs("../../modules/yara_x/analyze.py")
	return Config{EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"), PythonSandbox: &process.SandboxConfig{BubblewrapSHA256: hash("/usr/bin/bwrap"), PrlimitSHA256: hash("/usr/bin/prlimit")}, NativeEngines: []engines.CapturedConfig{
		{Kind: "yara", ExecutableSHA256: hash("/usr/bin/yara"), RulesPath: rules, RulesSHA256: hash(rules), RulesFormat: "yar", Publisher: "Synthetic", Version: "fixture", License: "CC0-1.0", Expires: time.Now().Add(time.Hour)},
		{Kind: "yara-x", Python: python, ExecutableSHA256: hash(python), Script: script, ScriptSHA256: hash(script), Runtime: process.PythonRuntime{Archive: runtime, SHA256: hash(runtime)}, RulesPath: rules, RulesSHA256: hash(rules), RulesFormat: "yar", Publisher: "Synthetic", Version: "1.25.0", License: "CC0-1.0", Expires: time.Now().Add(time.Hour)},
		{Kind: "clamav", ExecutableSHA256: hash("/usr/bin/clamscan"), RulesPath: signatures, RulesSHA256: hash(signatures), RulesFormat: "ndb", Publisher: "Synthetic", Version: "fixture", License: "CC0-1.0", Expires: time.Now().Add(time.Hour)},
	}}
}

func TestActualAPKDEXNativePipeline(t *testing.T) {
	c := syntheticDEXScanConfig(t, t.TempDir())
	v, err := vault.New(c.EvidenceRoot, c.KeyRoot)
	if err != nil {
		t.Fatal(err)
	}
	log, err := v.NewAuditLog()
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	apk := fixtureAPK()
	dex, err := acquisition.APKDEX(t.Context(), apk)
	if err != nil {
		t.Fatal(err)
	}
	compressedAPK := func(sizeMiB int, marker []byte) []byte {
		t.Helper()
		var output bytes.Buffer
		archive := zip.NewWriter(&output)
		member, err := archive.Create("resource.bin")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = member.Write(marker); err != nil {
			t.Fatal(err)
		}
		block := bytes.Repeat([]byte("x"), 1<<20)
		for range sizeMiB {
			if _, err = member.Write(block); err != nil {
				t.Fatal(err)
			}
		}
		if err = archive.Close(); err != nil {
			t.Fatal(err)
		}
		if output.Len() >= 32<<20 {
			t.Fatal("archive must use the ordinary input profile")
		}
		return output.Bytes()
	}
	expanded := compressedAPK(72, []byte("dex\n035\x00GUARD_SYNTHETIC_DEX"))
	oversized := compressedAPK(101, nil)
	for name, data := range map[string][]byte{
		"apk.0001.apk": apk, "dex.0001.000.dex": dex["classes.dex"], "expanded.apk": expanded,
		"limit.apk": oversized, "properties.txt": []byte("benign synthetic metadata"),
	} {
		if err := v.Put(name, data); err != nil {
			t.Fatal(err)
		}
	}
	capture := &apkCapture{Schema: 1, Complete: true, Files: []apkFile{
		{Artifact: "apk.0001.apk"}, {Artifact: "dex.0001.000.dex", Parent: "apk.0001.apk", Member: "classes.dex"},
		{Artifact: "expanded.apk"}, {Artifact: "limit.apk"},
	}}
	// An inventory above the old 64 MiB boundary still fits the scanner profile.
	filler := bytes.Repeat([]byte("z"), 24<<20)
	for index := range 3 {
		name := fmt.Sprintf("fixture-%d.bin", index)
		if err := v.Put(name, filler); err != nil {
			t.Fatal(err)
		}
		capture.Files = append(capture.Files, apkFile{Artifact: name})
	}
	r := &model.Report{Schema: 1, CaseID: v.ID, Host: map[string]any{"trust": "UNKNOWN"}, Started: time.Now().UTC()}
	if err := New(c).analyzePreservedNative(context.Background(), r, v, log, map[string]string{"properties": "benign synthetic metadata"}, capture, true); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"yara", "yara-x", "clamav"} {
		raw, err := v.ReadVerified("native." + kind + ".0000.json")
		if err != nil {
			t.Fatal(err)
		}
		var result engines.CapturedResult
		expectedStatus := "COMPLETED"
		if kind == "clamav" {
			expectedStatus = "PARTIAL"
		}
		if json.Unmarshal(raw, &result) != nil || result.Status != expectedStatus || len(result.Artifacts) != 8 {
			t.Fatal(kind, string(raw))
		}
		positive, negative := false, false
		for _, row := range result.Artifacts {
			if row.Artifact == "dex.0001.000.dex" && len(row.Matches) > 0 {
				positive = true
			}
			if row.Artifact == "properties.txt" && len(row.Matches) == 0 && row.Status == "COMPLETED" {
				negative = true
			}
		}
		if !positive || !negative {
			t.Fatal("real positive/negative byte control missing", kind)
		}
		rows := checkNativeHashLinks(t, v, r, kind)
		if kind == "clamav" {
			statuses := map[string]string{}
			for _, row := range rows {
				statuses[row.Artifact] = row.Status
			}
			if statuses["properties.txt"] != "COMPLETED" || statuses["limit.apk"] != "PARTIAL" || statuses["expanded.apk"] != "COMPLETED" {
				t.Fatal("per-artifact limit coverage was flattened", statuses)
			}
			expandedMatch := false
			for _, finding := range result.Findings {
				if finding.Artifact == "limit.apk" {
					t.Fatal("scanner limit was promoted to a malware finding")
				}
				if finding.Artifact == "expanded.apk" {
					expandedMatch = true
				}
			}
			if !expandedMatch {
				t.Fatal("ClamAV missed the marker inside a 72 MiB compressed member")
			}
		}

	}
	traceRaw, err := v.ReadVerified("native.schedule.0000.json")
	if err != nil {
		t.Fatal(err)
	}
	var scheduled struct {
		Trace scheduler.Trace `json:"trace"`
	}
	if err = json.Unmarshal(traceRaw, &scheduled); err != nil {
		t.Fatal(err)
	}
	for _, job := range scheduled.Trace.Results {
		if job.Status != "COMPLETED" {
			t.Fatal("valid partial analysis was treated as a failed resource job", job)
		}
	}
	if err := finalizeCase(v, r, log, filepath.Join(v.Root, "audit.pending"), "session"); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Verify(v.Root); err != nil {
		t.Fatal(err)
	}
}

func TestActualWholeChunkedAPKScans(t *testing.T) {
	for _, size := range []int{35, 135} {
		t.Run(fmt.Sprintf("%d_MiB", size), func(t *testing.T) { testActualWholeChunkedAPK(t, size) })
	}
	if os.Getenv("GUARD_REQUIRE_APK_VIEW") == "1" {
		t.Run("260_MiB", func(t *testing.T) { testActualWholeChunkedAPK(t, 260) })
	}
}

func testActualWholeChunkedAPK(t *testing.T, sizeMiB int) {
	t.Helper()
	root := t.TempDir()
	c := syntheticDEXScanConfig(t, root)
	const marker = "GUARD_LARGE_INERT_ARCHIVE_TAIL"
	for i := range c.NativeEngines {
		engine := &c.NativeEngines[i]
		data := []byte(`rule LargeAPKFixture { strings: $a = "` + marker + `" condition: $a }`)
		if engine.Kind == "clamav" {
			data = []byte("GuardLargeAPKFixture:0:*:" + hex.EncodeToString([]byte(marker)) + "\n")
		}
		if err := os.WriteFile(engine.RulesPath, data, 0600); err != nil {
			t.Fatal(err)
		}
		engine.RulesSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	var payload bytes.Buffer
	zw := zip.NewWriter(&payload)
	if sizeMiB > 256 {
		for i := range 9025 {
			if _, err := zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("assets/pad-%04d", i), Method: zip.Store}); err != nil {
				t.Fatal(err)
			}
		}
	}
	asset, err := zw.CreateHeader(&zip.FileHeader{Name: "assets/fixture.bin", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := asset.Write(bytes.Repeat([]byte("j"), sizeMiB<<20)); err != nil {
		t.Fatal(err)
	}
	if _, err := asset.Write([]byte(marker)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(c.EvidenceRoot, c.KeyRoot)
	if err != nil {
		t.Fatal(err)
	}
	log, err := v.NewAuditLog()
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	var chunks []string
	for offset := 0; offset < payload.Len(); offset += vault.BackupChunkSize {
		name := fmt.Sprintf("source-archive-part-%02d.bin", len(chunks))
		if err := v.Put(name, payload.Bytes()[offset:min(payload.Len(), offset+vault.BackupChunkSize)]); err != nil {
			t.Fatal(err)
		}
		chunks = append(chunks, name)
	}
	receipt := []byte(`{"fixture":"synthetic encrypted APK receipt"}`)
	if err := v.Put("apk.receipt.json", receipt); err != nil {
		t.Fatal(err)
	}
	source := apkSignatureInput{name: "apk.receipt.json", size: int64(payload.Len()), hash: fmt.Sprintf("%x", sha256.Sum256(payload.Bytes())),
		large: &largeAPKPayload{Chunks: chunks, TransportBytes: int64(payload.Len()), ReceiptSHA256: fmt.Sprintf("%x", sha256.Sum256(receipt))}}
	report := &model.Report{Schema: 1, CaseID: v.ID, Host: map[string]any{"trust": "UNKNOWN"}, Started: time.Now().UTC()}
	if err := analyzeLargeAPKNative(t.Context(), c, report, v, log, []apkSignatureInput{source}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 3 {
		for _, engine := range c.NativeEngines {
			data, err := v.ReadVerified("native.large." + engine.Kind + ".0000.json")
			t.Logf("%s synthetic scanner result: %s (%v)", engine.Kind, data, err)
		}
		t.Fatalf("all three engines should match the inert marker beyond 32 MiB: %+v", report.Checks)
	}
	for _, engine := range c.NativeEngines {
		var rows []importedScan
		raw, err := v.ReadVerified("native.large." + engine.Kind + ".inventory.json")
		if err != nil || json.Unmarshal(raw, &rows) != nil || len(rows) != 1 || rows[0].Status != "COMPLETED" ||
			rows[0].PayloadSHA256 != source.hash || rows[0].ArtifactSHA256 != source.large.ReceiptSHA256 {
			t.Fatalf("lost authentication or whole APK coverage for %s: %s %v", engine.Kind, raw, err)
		}
		files := []acquisition.ImportedFile{{
			Path: "source.apk", Artifact: source.name, SHA256: source.hash, Size: source.size,
			Status: "PRESERVED", Chunks: chunks, ReceiptSHA256: source.large.ReceiptSHA256,
		}}
		merged, err := scanImportedNativeFiles(t.Context(), c, report, v, engine, files, "native.large")
		if err != nil || len(merged) != 1 || merged[0] != rows[0] {
			t.Fatalf("import report lost whole APK coverage from %s: %+v, %v", engine.Kind, merged, err)
		}
	}
	if err := finalizeCase(v, report, log, filepath.Join(v.Root, "audit.pending"), "session"); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Verify(v.Root); err != nil {
		t.Fatal(err)
	}
}

func configureWholeFileFixtureRules(t *testing.T, c *Config, tail []byte) {
	t.Helper()
	for i := range c.NativeEngines {
		engine := &c.NativeEngines[i]
		rule := []byte(fmt.Sprintf(`rule BackupTail { strings: $a = "%s" condition: $a }`, tail))
		if engine.Kind == "clamav" {
			rule = []byte("GuardBackupTail:0:*:" + hex.EncodeToString(tail) + "\n")
		}
		if err := os.WriteFile(engine.RulesPath, rule, 0600); err != nil {
			t.Fatal(err)
		}
		engine.RulesSHA256 = fmt.Sprintf("%x", sha256.Sum256(rule))
	}
}

func TestLargeSamsungMemberScannedAndReplayed(t *testing.T) {
	root := t.TempDir()
	c := syntheticDEXScanConfig(t, root)
	payload := bytes.Repeat([]byte("x"), 33<<20)
	tail := []byte("GUARD_SYNTHETIC_BACKUP_TAIL")
	copy(payload[len(payload)-len(tail):], tail)
	configureWholeFileFixtureRules(t, &c, tail)
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	member, err := archive.Create("media/recording.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := member.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(root, "samsung.zip")
	if err := os.WriteFile(source, buffer.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	r, casePath, err := ImportSamsungBackup(t.Context(), c, source, true)
	if err != nil {
		t.Fatal(err)
	}
	check := func(report *model.Report, path string) string {
		t.Helper()
		opened, err := vault.Open(path, filepath.Join(c.KeyRoot, report.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"yara", "yara-x", "clamav"} {
			rows := checkNativeHashLinks(t, opened, report, kind)
			if len(rows) != 1 || rows[0].Status != "COMPLETED" || rows[0].PayloadSHA256 != fmt.Sprintf("%x", sha256.Sum256(payload)) {
				t.Fatalf("missing verified whole-file coverage from %s: %+v", kind, rows)
			}
		}
		if len(report.Findings) != 3 {
			t.Fatalf("the marker at the end of the saved file should match all three engines: %+v", report.Checks)
		}
		return filepath.Join(c.KeyRoot, report.CaseID+".key")
	}
	firstKey := check(r, casePath)
	if err := os.Rename(source, source+".removed"); err != nil {
		t.Fatal(err)
	}
	replayed, replayPath, err := Reanalyze(t.Context(), c, casePath, firstKey)
	if err != nil {
		t.Fatal(err)
	}
	replayKey := check(replayed, replayPath)
	restored := filepath.Join(root, "restored.zip")
	if _, err := vault.RestoreBackup(t.Context(), replayPath, replayKey, restored, true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(restored, "original-samsung.zip"))
	if err != nil || !bytes.Equal(data, buffer.Bytes()) {
		t.Fatalf("original ZIP did not round trip from the replay: %v", err)
	}
}

func TestDiskImageByteScanAndReplay(t *testing.T) {
	root := t.TempDir()
	c := syntheticDEXScanConfig(t, root)
	tail := []byte("GUARD_RAW_IMAGE_FIXTURE_TAIL")
	configureWholeFileFixtureRules(t, &c, tail)
	source := filepath.Join(root, "saved-disk.img")
	fixture, err := os.OpenFile(source, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	const size = 129 << 20
	if _, err := fixture.WriteAt(tail, size-int64(len(tail))); err != nil {
		fixture.Close()
		t.Fatal(err)
	}
	if err := fixture.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := AnalyzeDiskImage(t.Context(), c, source, false); err == nil {
		t.Fatal("byte scanning started without consent")
	}
	originalDigest, err := integrity.Digest(source)
	if err != nil {
		t.Fatal(err)
	}
	report, casePath, err := AnalyzeDiskImage(t.Context(), c, source, true)
	if err != nil {
		t.Fatal(err)
	}
	check := func(report *model.Report, path string) {
		t.Helper()
		opened, err := vault.Open(path, filepath.Join(c.KeyRoot, report.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		for _, engine := range c.NativeEngines {
			id := "disk-image-bytes-" + engine.Kind
			rows := checkNativeHashLinks(t, opened, report, id)
			if len(rows) != 1 || rows[0].Status != "COMPLETED" || rows[0].PayloadSHA256 != originalDigest {
				raw, _ := opened.ReadVerified("native.large." + engine.Kind + ".0000.json")
				t.Fatalf("missing verified byte scan from %s: %+v %s", engine.Kind, rows, raw)
			}
		}
		if len(report.Findings) != 3 || !report.Acquisition.Saved.Complete || report.Acquisition.Saved.OriginalSHA256 != originalDigest {
			t.Fatalf("the known raw byte matches or original preservation were lost: %+v", report.Checks)
		}
		for _, finding := range report.Findings {
			if finding.Artifact != "backup.json" {
				t.Fatal("raw byte match was attributed to a different source", finding)
			}
		}
	}
	check(report, casePath)
	if err := os.Rename(source, source+".unavailable"); err != nil {
		t.Fatal(err)
	}
	replayed, replayPath, err := Reanalyze(t.Context(), c, casePath, filepath.Join(c.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	check(replayed, replayPath)
	dest := filepath.Join(root, "restored")
	if _, err := vault.RestoreBackup(t.Context(), replayPath, filepath.Join(c.KeyRoot, replayed.CaseID+".key"), dest, true); err != nil {
		t.Fatal(err)
	}
	digest, err := integrity.Digest(filepath.Join(dest, "original-image.img"))
	if err != nil || digest != originalDigest {
		t.Fatalf("replayed disk image could not be restored exactly: %v", err)
	}
}

func TestActualOfflineDeepDEXImportAndReplay(t *testing.T) {
	for _, tc := range []struct {
		prefix       string
		importBackup func(context.Context, Config, string, bool) (*model.Report, string, error)
	}{
		{"androidqf", ImportAndroidQF},
		{"samsung", ImportSamsungBackup},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			testOfflineDeepDEXImportAndReplay(t, tc.prefix, tc.importBackup)
		})
	}
}

func testOfflineDeepDEXImportAndReplay(t *testing.T, prefix string, importBackup func(context.Context, Config, string, bool) (*model.Report, string, error)) {
	t.Helper()
	root := t.TempDir()
	c := syntheticDEXScanConfig(t, root)
	source := filepath.Join(root, "capture")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	positive := buildAPKFixture(true)
	positiveDEX := []byte("dex\n035\x00GUARD_SYNTHETIC_DEX")
	c.Python = c.NativeEngines[1].Python
	c.PythonSHA256 = c.NativeEngines[1].ExecutableSHA256
	bundle := fmt.Appendf(nil, `{"type":"bundle","objects":[
		{"type":"indicator","id":"fixture-apk","pattern":"[file:hashes.'SHA-256' = '%x']"},
		{"type":"indicator","id":"fixture-dex","pattern":"[file:hashes.'SHA-256' = '%x']"},
		{"type":"indicator","id":"fixture-unassessed","pattern":"[domain-name:value = 'example.invalid']"}
	]}`, sha256.Sum256(positive), sha256.Sum256(positiveDEX))
	var compact bytes.Buffer
	if err := json.Compact(&compact, bundle); err != nil {
		t.Fatal(err)
	}
	c.IOC = syntheticIOCWithBundle(t, filepath.Join(root, "iocs"), compact.Bytes())
	var negative bytes.Buffer
	z := zip.NewWriter(&negative)
	member, err := z.Create("classes2.dex")
	if err != nil {
		t.Fatal(err)
	}
	negativeDEX := []byte("dex\n035\x00inert negative fixture")
	if _, err = member.Write(negativeDEX); err != nil {
		t.Fatal(err)
	}
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	bad := []byte("malformed APK preserved for the coverage control")
	for name, data := range map[string][]byte{"positive.apk": positive, "negative.APK": negative.Bytes(), "bad.apk": bad} {
		if err = os.WriteFile(filepath.Join(source, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	report, casePath, err := importBackup(t.Context(), c, source, true)
	if err != nil {
		t.Fatal(err)
	}
	check := func(r *model.Report, casePath string) {
		t.Helper()
		v, err := vault.Open(casePath, filepath.Join(c.KeyRoot, r.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		requireHealthyOfflineIntegrity(t, v, c.Python, c.IOC.Script)
		read := func(name string, into any) {
			t.Helper()
			data, err := v.ReadVerified(name)
			if err != nil {
				t.Fatalf("%s: %v; report checks: %+v", name, err, r.Checks)
			}
			if err = json.Unmarshal(data, into); err != nil {
				t.Fatal(err)
			}
		}
		var inventory struct {
			APKs []importedAPKDEX `json:"apks"`
		}
		read(prefix+".dex.json", &inventory)
		if len(inventory.APKs) != 3 {
			t.Fatalf("wrong APK coverage: %+v", inventory)
		}
		bySHA := map[string]importedAPKDEX{}
		for _, row := range inventory.APKs {
			data, err := v.ReadVerified(row.APK)
			if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != row.SHA256 {
				t.Fatalf("unbound parent APK: %+v, %v", row, err)
			}
			bySHA[row.SHA256] = row
		}
		badRow := bySHA[fmt.Sprintf("%x", sha256.Sum256(bad))]
		if badRow.Status != "PARTIAL" || len(badRow.DEX) != 0 || r.Conclusion != "INCONCLUSIVE" {
			t.Fatalf("malformed APK was promoted to a complete check: %+v", badRow)
		}
		pos := bySHA[fmt.Sprintf("%x", sha256.Sum256(positive))]
		neg := bySHA[fmt.Sprintf("%x", sha256.Sum256(negative.Bytes()))]
		if pos.Status != "PARTIAL" || len(pos.DEX) != 1 || pos.DEX[0].Member != "classes.dex" ||
			neg.Status != "COMPLETED" || len(neg.DEX) != 1 || neg.DEX[0].Member != "classes2.dex" {
			t.Fatalf("missing exact APK member binding: %+v, %+v", pos, neg)
		}
		for _, d := range []importedDEX{pos.DEX[0], neg.DEX[0]} {
			data, err := v.ReadVerified(d.Artifact)
			if err != nil || len(data) != d.Size || fmt.Sprintf("%x", sha256.Sum256(data)) != d.SHA256 {
				t.Fatalf("derived DEX was not preserved: %+v, %v", d, err)
			}
		}
		statuses := map[string]string{}
		for _, check := range r.Checks {
			statuses[check.ID] = check.Status
		}
		if statuses[prefix+"-dex-derivation"] != "PARTIAL" {
			t.Fatal("incomplete derivation missing from signed report")
		}
		var ioc modules.IOCResponse
		iocResultName := prefix + ".ioc.analysis.json"
		iocProvenance := prefix + ".ioc.provenance.json"
		read(iocResultName, &ioc)
		if statuses[prefix+"-apk-dex-ioc"] != "PARTIAL" || ioc.Supported != 3 || ioc.Unassessed != 1 ||
			ioc.ArtifactCount != 5 || len(ioc.Findings) != 2 || ioc.Isolation != "LINUX_NAMESPACE_SECCOMP_RLIMIT" {
			t.Fatalf("APK/DEX hash matcher coverage or isolation incorrect: %+v", ioc)
		}
		if _, err := v.ReadVerified("ioc.database.json"); err != nil {
			t.Fatal(err)
		}
		if _, err := v.ReadVerified(iocProvenance); err != nil {
			t.Fatal(err)
		}
		iocEvidence := map[string]string{}
		for _, finding := range r.Findings {
			if a := finding.Assessment; a != nil && a.AnalysisArtifact == iocResultName && a.ProvenanceArtifact == iocProvenance {
				iocEvidence[finding.Artifact] = a.ArtifactSHA256
			}
		}
		if len(iocEvidence) != 2 || iocEvidence[pos.APK] != pos.SHA256 || iocEvidence[pos.DEX[0].Artifact] != pos.DEX[0].SHA256 {
			t.Fatal("signed findings did not bind both hash matches to actual evidence", iocEvidence)
		}
		for _, kind := range []string{"yara", "yara-x", "clamav"} {
			checkNativeHashLinks(t, v, r, kind)
			id := prefix + "-dex-" + kind
			if statuses[id] != "PARTIAL" {
				t.Fatal("incomplete DEX coverage hidden by successful scanner", id, statuses[id])
			}
			rows := checkNativeHashLinks(t, v, r, id)
			if len(rows) != 2 || rows[0].Result == "" || rows[0].Result != rows[1].Result {
				t.Fatalf("%s did not analyze both derived DEX inputs: %+v", kind, rows)
			}
			var result engines.CapturedResult
			read(rows[0].Result, &result)
			if result.Isolation != "LINUX_NAMESPACE_SECCOMP_RLIMIT" || len(result.Artifacts) != 2 {
				t.Fatalf("%s did not produce both isolated scanner results: %+v", kind, result)
			}
			for _, row := range result.Artifacts {
				switch row.Artifact {
				case pos.DEX[0].Artifact:
					if row.SHA256 != pos.DEX[0].SHA256 || row.Status != "COMPLETED" || len(row.Matches) != 1 {
						t.Fatalf("%s missed positive DEX control: %+v", kind, row)
					}
				case neg.DEX[0].Artifact:
					if row.SHA256 != neg.DEX[0].SHA256 || row.Status != "COMPLETED" || len(row.Matches) != 0 {
						t.Fatalf("%s misreported negative DEX control: %+v", kind, row)
					}
				default:
					t.Fatal("scanner returned an unknown evidence reference", row.Artifact)
				}
			}
		}
	}
	check(report, casePath)
	if err = os.Rename(source, source+".removed"); err != nil {
		t.Fatal(err)
	}
	replayed, replayPath, err := Reanalyze(t.Context(), c, casePath, filepath.Join(c.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	check(replayed, replayPath)
	if err = vault.Export(replayPath, filepath.Join(root, "deep-replay.zip")); err != nil {
		t.Fatal(err)
	}
}

func checkNativeHashLinks(t *testing.T, v *vault.Vault, r *model.Report, id string) []importedScan {
	t.Helper()
	read := func(artifact, digest string) []byte {
		t.Helper()
		data, err := v.ReadVerified(artifact)
		if err != nil || digest != fmt.Sprintf("%x", sha256.Sum256(data)) {
			t.Fatalf("%s has no verified hash link for %s: %v", id, artifact, err)
		}
		return data
	}
	for _, check := range r.Checks {
		if check.ID != id {
			continue
		}
		var rows []importedScan
		if err := json.Unmarshal(read(check.Artifact, check.ArtifactSHA256), &rows); err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			read(row.Artifact, row.ArtifactSHA256)
			if row.Result != "" {
				read(row.Result, row.ResultSHA256)
			} else if row.Status == "COMPLETED" || row.ResultSHA256 != "" {
				t.Fatalf("%s has an inconsistent result reference for %s", id, row.Artifact)
			}
		}
		return rows
	}
	t.Fatalf("missing coverage check %s", id)
	return nil
}
