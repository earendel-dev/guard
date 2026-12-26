package investigation

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func TestCancelledSavedImportLeavesSignedPartialCase(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("Linux sealed capture required")
	}
	for _, format := range []string{acquisition.FormatAndroidQF, acquisition.FormatSamsungBackup, acquisition.FormatIOSBackup} {
		t.Run(format, func(t *testing.T) {
			root := t.TempDir()
			source := filepath.Join(root, "source")
			if err := os.Mkdir(source, 0700); err != nil {
				t.Fatal(err)
			}
			contents := map[string][]byte{"first.bin": []byte("preserved fixture"), "later.bin": []byte("untouched fixture")}
			for name, data := range contents {
				if err := os.WriteFile(filepath.Join(source, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			selected := source
			var originalZIP bytes.Buffer
			if format == acquisition.FormatIOSBackup {
				archive := zip.NewWriter(&originalZIP)
				for _, name := range []string{"first.bin", "later.bin"} {
					file, err := archive.Create(name)
					if err != nil {
						t.Fatal(err)
					}
					if _, err = file.Write(contents[name]); err != nil {
						t.Fatal(err)
					}
				}
				if err := archive.Close(); err != nil {
					t.Fatal(err)
				}
				selected = filepath.Join(root, "source.zip")
				if err := os.WriteFile(selected, originalZIP.Bytes(), 0600); err != nil {
					t.Fatal(err)
				}
			}
			c := Config{EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"), ADB: "MUST_NEVER_RUN"}
			service := New(c)
			path, err := service.offlineSession(t.Context(), "IMPORTING_ANDROIDQF", func(ctx context.Context) (*model.Report, string, error) {
				return runGuardedOffline(ctx, c, "IMPORTING_ANDROIDQF", func(ctx context.Context) (*model.Report, string, error) {
					ctx, cancel := context.WithCancel(ctx)
					defer cancel()
					interrupt := cancelAfterCaseArtifact{Context: ctx, cancel: cancel, pattern: filepath.Join(c.EvidenceRoot, "*", "qf.0000.bin.sealed")}
					return importSavedCaptureUnchecked(interrupt, c, selected, true, format, false, nil)
				}, selected)
			})
			if !errors.Is(err, context.Canceled) || path == "" {
				t.Fatalf("cancellation did not retain the selected case: %q, %v", path, err)
			}
			opened, err := vault.Open(path, filepath.Join(c.KeyRoot, filepath.Base(path)+".key"))
			if err != nil {
				t.Fatal("preserved prefix was not signed and reopenable", err)
			}
			var report model.Report
			readJSON := func(name string, target any) {
				t.Helper()
				data, err := opened.ReadVerified(name)
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(data, target); err != nil {
					t.Fatal(err)
				}
			}
			readJSON("report.json", &report)
			saved := report.Acquisition.Saved
			if report.Conclusion != "INCONCLUSIVE" || saved.Complete || saved.PreservedFiles != 1 || saved.PreservedBytes != int64(len(contents["first.bin"])) || len(report.Findings) != 0 {
				t.Fatalf("cancelled import claimed an incorrect result: %+v, %+v", report.Checks, saved)
			}
			var inventory acquisition.Import
			readJSON(saved.Inventory, &inventory)
			if len(inventory.Files) != 2 || inventory.Files[0].Status != "PRESERVED" || inventory.Files[1].Status != "NOT_IMPORTED" {
				t.Fatalf("incomplete inventory lost coverage: %+v", inventory.Files)
			}
			data, err := opened.ReadVerified(inventory.Files[0].Artifact)
			if err != nil || !bytes.Equal(data, contents["first.bin"]) {
				t.Fatal("preserved prefix differs from the original", err)
			}
			if originalZIP.Len() > 0 {
				if inventory.Container == nil || !inventory.Container.Complete || len(inventory.Container.Chunks) != 1 {
					t.Fatal("original ZIP accounting was lost", inventory.Container)
				}
				stored, err := opened.ReadVerified(inventory.Container.Chunks[0])
				if err != nil || !bytes.Equal(stored, originalZIP.Bytes()) {
					t.Fatal("original ZIP bytes were not retained", err)
				}
			}
			raw, err := opened.ReadVerified("audit.jsonl")
			if err != nil {
				t.Fatal(err)
			}
			events, err := audit.Parse(raw)
			if err != nil || len(events) == 0 || !bytes.Contains(raw, []byte(`"CANCELLED"`)) {
				t.Fatal("verified audit has no cancellation event", err)
			}
			if err = service.Export(filepath.Join(root, "partial-case.zip")); err != nil {
				t.Fatal("partial case cannot be exported through the selected-case path", err)
			}
			for name, want := range contents {
				got, err := os.ReadFile(filepath.Join(source, name))
				if err != nil || !bytes.Equal(got, want) {
					t.Fatal("the source changed", err)
				}
			}
		})
	}
}

type cancelAfterCaseArtifact struct {
	context.Context
	cancel  context.CancelFunc
	pattern string
}

func (c cancelAfterCaseArtifact) Err() error {
	if matches, _ := filepath.Glob(c.pattern); len(matches) != 0 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestAndroidQFImportEndToEnd(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("Linux sealed capture required")
	}
	root := t.TempDir()
	source := filepath.Join(root, "source")
	os.Mkdir(source, 0700)
	apkBytes := []byte("synthetic parser fixture with no executable payload")
	apkSHA256 := fmt.Sprintf("%x", sha256.Sum256(apkBytes))
	signerSHA256 := strings.Repeat("b", 64)
	inputs := map[string][]byte{
		"getprop.txt": []byte("[ro.product.model]: [Synthetic]\n[ro.product.manufacturer]: [Fixture Vendor]\n" +
			"[ro.build.version.release]: [15]\n[ro.build.version.security_patch]: [2026-10-01]\n"),
		"packages.json":        []byte(fmt.Sprintf(`[{"name":"com.example","installer":"com.example.store","uid":1010000,"disabled":false,"system":false,"third_party":true,"files":[{"path":"/synthetic/base.apk","sha256":"%s","verified_certificate":true,"certificate":{"Sha256":"%s","Subject":"Synthetic only"}}]}]`, apkSHA256, signerSHA256)),
		"apks/com.example.apk": apkBytes, "arbitrary.bin": {0, 255, 128, 0},
		"payload.py": []byte(`raise RuntimeError("EVIDENCE_MUST_NEVER_EXECUTE")`),
	}
	marker := []byte("GUARD_IMPORTED_FILE_FIXTURE_2026")
	inputs["inert-marker.bin"] = marker
	inputs["empty.log"] = []byte{}
	inputs["logs/collector.log"] = []byte("synthetic saved log")
	inputs["env.txt"] = []byte("PATH=/synthetic/fixture\n")
	inputs["acquisition.json"] = []byte(`{"module_results":[{"module":"packages","status":"completed"},{"module":"backup","status":"skipped"}]}`)
	for name, data := range inputs {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(source, name)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(source, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	c := Config{ADB: "MUST_NEVER_RUN", EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	if path := os.Getenv("GUARD_TEST_MVT_RUNTIME"); path != "" {
		python, _ := filepath.EvalSymlinks("/usr/bin/python3")
		c.Python = python
		c.PythonSHA256, _ = broker.Digest(python)
		b, _ := broker.Digest("/usr/bin/bwrap")
		p, _ := broker.Digest("/usr/bin/prlimit")
		c.PythonSandbox = &process.SandboxConfig{BubblewrapSHA256: b, PrlimitSHA256: p}
		worker, _ := filepath.Abs("../../modules/mvt_offline/analyze.py")
		hash, _ := broker.Digest(worker)
		archiveHash, _ := broker.Digest(path)
		version := os.Getenv("GUARD_TEST_MVT_VERSION")
		if version == "" {
			version = mvtNextVersion
		}
		c.MVT = &modules.MVTConfig{Script: worker, SHA256: hash, Version: version, Runtime: process.PythonRuntime{Archive: path, SHA256: archiveHash}}
		c.IOC = syntheticIOC(t, filepath.Join(root, "ioc-store"))
	}
	if os.Getenv("GUARD_REQUIRE_NATIVE") == "1" {
		if c.PythonSandbox == nil {
			b, _ := broker.Digest("/usr/bin/bwrap")
			p, _ := broker.Digest("/usr/bin/prlimit")
			c.PythonSandbox = &process.SandboxConfig{BubblewrapSHA256: b, PrlimitSHA256: p}
		}
		for _, kind := range []string{"yara", "clamav"} {
			binary, format, rules := "/usr/bin/yara", "yar", []byte(`rule ImportedFixture { strings: $a="GUARD_IMPORTED_FILE_FIXTURE_2026" condition: $a }`)
			if kind == "clamav" {
				binary, format = "/usr/bin/clamscan", "hdb"
				rules = []byte(fmt.Sprintf("%x:%d:guard.Import\n", md5.Sum(marker), len(marker)))
			}
			path := filepath.Join(root, "fixture."+format)
			if err := os.WriteFile(path, rules, 0600); err != nil {
				t.Fatal(err)
			}
			hash, _ := broker.Digest(binary)
			rulesHash, _ := broker.Digest(path)
			c.NativeEngines = append(c.NativeEngines, engines.CapturedConfig{Kind: kind, ExecutableSHA256: hash, RulesPath: path, RulesSHA256: rulesHash, RulesFormat: format, Publisher: "guard inert fixtures", Version: "test", License: "CC0-1.0", Expires: time.Now().Add(time.Hour)})
		}
	}
	if _, _, err := ImportAndroidQF(context.Background(), c, source, false); err == nil {
		t.Fatal("unconsented forensic import accepted")
	}
	r, path, err := ImportAndroidQF(context.Background(), c, source, true)
	if err != nil {
		t.Fatal(err)
	}
	if r.Conclusion != "INCONCLUSIVE" {
		t.Fatal("import completeness promoted to full device assessment", r)
	}
	if r.Device["model"] != "Synthetic" || r.Device["manufacturer"] != "Fixture Vendor" || r.Device["android"] != "15" ||
		r.Device["security_patch"] != "2026-10-01" {
		t.Fatalf("preserved Android properties were not shown: %+v", r.Device)
	}
	v, err := vault.Open(path, filepath.Join(c.KeyRoot, r.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	requireHealthyOfflineIntegrity(t, v)
	data, err := v.Read("androidqf.import.json")
	if err != nil {
		t.Fatal(err)
	}
	var imported acquisition.Import
	if err = json.Unmarshal(data, &imported); err != nil || !imported.Complete || len(imported.Files) != len(inputs) {
		t.Fatal("incomplete import inventory", string(data), err)
	}
	if r.Acquisition == nil || r.Acquisition.Method != "SAVED_CAPTURE_IMPORT" || r.Acquisition.ReadOnlyConsent || r.Acquisition.Saved == nil {
		t.Fatalf("wrong acquisition method in the signed report source: %+v", r.Acquisition)
	}
	saved := r.Acquisition.Saved
	if !saved.OwnerConsent || !saved.Complete || saved.Format != acquisition.FormatAndroidQF || saved.Inventory != "androidqf.import.json" || saved.ArchiveBytes != nil || saved.OriginalSHA256 != "" || saved.PreservedFiles != len(inputs) || saved.PreservedBytes != imported.TotalBytes {
		t.Fatalf("directory preservation does not match the case inventory: %+v", saved)
	}
	wantDigest := fmt.Sprintf("%x", sha256.Sum256(data))
	verifiedCoverage, verifiedProperties, verifiedEnvironment := false, false, false
	for _, check := range r.Checks {
		if check.ID == "androidqf-import" {
			verifiedCoverage = check.ArtifactSHA256 == wantDigest && check.Started != nil && check.Finished != nil && !check.Finished.Before(*check.Started)
		}
		if check.ID == "androidqf-device-properties" {
			verifiedProperties = check.Status == "COMPLETED" && check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(inputs["getprop.txt"]))
		}
		if check.ID == "androidqf-environment-file" {
			verifiedEnvironment = check.Status == "COMPLETED" && check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(inputs["env.txt"]))
		}
	}
	if !verifiedCoverage || !verifiedProperties || !verifiedEnvironment {
		t.Fatal("report did not bind the acquisition times and inventory digest")
	}
	checkCapturedPackageInventory(t, v, signerSHA256, apkSHA256)
	for _, file := range imported.Files {
		copied, err := v.Read(file.Artifact)
		original, e := os.ReadFile(filepath.Join(source, file.Path))
		if err != nil || e != nil || string(copied) != string(original) || string(original) != string(inputs[file.Path]) {
			t.Fatal("original changed or evidence omitted", file.Path, err, e)
		}
	}
	if c.MVT != nil {
		data, err := v.Read("mvt.analysis.json")
		if err != nil {
			failure, _ := v.Read("mvt.failure.json")
			t.Fatal(err, string(failure))
		}
		var mvt modules.MVTResponse
		if err = json.Unmarshal(data, &mvt); err != nil || mvt.Mode != "ANDROIDQF_IMPORT" || len(mvt.Inputs) != len(inputs) || len(mvt.Findings) != 1 {
			t.Fatal("MVT did not analyze complete imported capture", string(data), err)
		}
	}
	if err = vault.Export(path, filepath.Join(root, "complete.zip")); err != nil {
		t.Fatal(err)
	}
	if replayed, replayPath, e := Reanalyze(context.Background(), c, path, filepath.Join(c.KeyRoot, r.CaseID+".key")); e != nil {
		t.Fatal("saved imported case could not be replayed", e)
	} else {
		replayedVault, err := vault.Open(replayPath, filepath.Join(c.KeyRoot, replayed.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		checkCapturedPackageInventory(t, replayedVault, signerSHA256, apkSHA256)
		if replayed.Conclusion != "INCONCLUSIVE" {
			t.Fatal("import replay declared full device assessment")
		}
		if e = vault.Export(replayPath, filepath.Join(root, "replayed-complete.zip")); e != nil {
			t.Fatal(e)
		}
	}
	for _, engine := range c.NativeEngines {
		data, err := v.Read("androidqf." + engine.Kind + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var rows []importedScan
		if err = json.Unmarshal(data, &rows); err != nil || len(rows) != len(inputs) {
			t.Fatal("incomplete native per-file accounting", err)
		}
		for _, row := range rows {
			if row.Status != "COMPLETED" || row.Result == "" {
				t.Fatal("imported input was not scanned", row)
			}
		}
	}
	var archiveBytes, hashCSV bytes.Buffer
	zipWriter := zip.NewWriter(&archiveBytes)
	for name, data := range inputs {
		name = "capture/" + name
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		header.Modified = time.Date(2024, 5, 17, 13, 49, 11, 0, time.FixedZone("fixture", 5*60*60+30*60))
		stream, e := zipWriter.CreateHeader(header)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = stream.Write(data); e != nil {
			t.Fatal(e)
		}
		fmt.Fprintf(&hashCSV, "%s,%x\n", name, sha256.Sum256(data))
	}
	stream, e := zipWriter.Create("capture/hashes.csv")
	if e != nil {
		t.Fatal(e)
	}
	stream.Write(hashCSV.Bytes())
	if e = zipWriter.Close(); e != nil {
		t.Fatal(e)
	}
	savedZIP := filepath.Join(root, "saved-capture.zip")
	if e = os.WriteFile(savedZIP, archiveBytes.Bytes(), 0600); e != nil {
		t.Fatal(e)
	}
	zipReport, zipCase, e := ImportAndroidQF(context.Background(), c, savedZIP, true)
	if e != nil {
		t.Fatal(e)
	}
	archiveScope := zipReport.Acquisition.Saved
	if !archiveScope.Complete || archiveScope.ArchiveBytes == nil || *archiveScope.ArchiveBytes != int64(archiveBytes.Len()) || archiveScope.OriginalSHA256 != fmt.Sprintf("%x", sha256.Sum256(archiveBytes.Bytes())) || archiveScope.PreservedFiles != len(inputs)+1 {
		t.Fatalf("ZIP preservation does not match the original archive: %+v", archiveScope)
	}
	verifiedSource := false
	skippedBackup := false
	for _, check := range zipReport.Checks {
		if check.ID == "source-acquisition-hashes" && check.Status == "COMPLETED" {
			verifiedSource = true
		}
		if check.ID == "source-qf-module-0001" && check.Status == "NOT_RUN" {
			skippedBackup = true
		}
	}
	if !verifiedSource || !skippedBackup || zipReport.Conclusion != "INCONCLUSIVE" {
		t.Fatal("upstream hashes or incomplete original module outcomes misrepresented", zipReport.Checks)
	}
	zipVault, e := vault.Open(zipCase, filepath.Join(c.KeyRoot, zipReport.CaseID+".key"))
	if e != nil {
		t.Fatal(e)
	}
	index, e := zipVault.Read("androidqf.import.json")
	if e != nil {
		t.Fatal(e)
	}
	var zipImport acquisition.Import
	if e = json.Unmarshal(index, &zipImport); e != nil || !zipImport.Complete || len(zipImport.Files) != len(inputs)+1 {
		t.Fatal("ZIP logical file inventory incomplete", e)
	}
	var original bytes.Buffer
	for _, chunk := range zipImport.Container.Chunks {
		data, e := zipVault.Read(chunk)
		if e != nil {
			t.Fatal(e)
		}
		original.Write(data)
	}
	if !bytes.Equal(original.Bytes(), archiveBytes.Bytes()) {
		t.Fatal("original ZIP not retained exactly")
	}
	checkZIPMVT := func(v *vault.Vault) {
		t.Helper()
		data, e := v.ReadVerified("mvt.analysis.json")
		if e != nil {
			failure, _ := v.ReadVerified("mvt.failure.json")
			t.Fatal(e, string(failure))
		}
		var result modules.MVTResponse
		if e = json.Unmarshal(data, &result); e != nil || len(result.Inputs) != len(inputs)+1 || len(result.Findings) != 1 {
			t.Fatal("real MVT did not consume whole ZIP import", e, string(data))
		}
		raw, e := v.ReadVerified(androidQFLogTimesArtifact)
		var comparison androidQFLogTimes
		if e != nil || json.Unmarshal(raw, &comparison) != nil || comparison.TimeBasis != "ZIP_LOCAL_TIME_WITHOUT_OFFSET" ||
			len(comparison.Rows) != 1 || comparison.Rows[0].Status != "VERIFIED" ||
			comparison.Rows[0].Source != "2024-05-17T13:49:10" || comparison.Rows[0].MVTTime != "2024-05-17 13:49:10.000000" {
			t.Fatalf("ZIP wall time disagreeing with the extended timestamp was not preserved: %s, %v", raw, e)
		}
	}
	if c.MVT != nil {
		checkZIPMVT(zipVault)
	}
	if e = os.Rename(savedZIP, savedZIP+".retained"); e != nil {
		t.Fatal(e)
	}
	if replayed, replayedPath, e := Reanalyze(context.Background(), c, zipCase, filepath.Join(c.KeyRoot, zipReport.CaseID+".key")); e != nil {
		t.Fatal("ZIP replay reopened the source or lost captured bytes", e)
	} else if e = vault.Export(replayedPath, filepath.Join(root, "replayed-archive.zip")); e != nil || replayed.Conclusion != "INCONCLUSIVE" {
		t.Fatal(e)
	} else if c.MVT != nil {
		replayedVault, e := vault.Open(replayedPath, filepath.Join(c.KeyRoot, replayed.CaseID+".key"))
		if e != nil {
			t.Fatal(e)
		}
		checkZIPMVT(replayedVault)
	}
	if c.MVT != nil {
		t.Run("stock system inventory output above one MiB", func(t *testing.T) {
			const count = 5602
			source := t.TempDir()
			files := make([]map[string]any, count)
			for i := range files {
				files[i] = map[string]any{"path": fmt.Sprintf("/system/fixture/%d/%s", i, strings.Repeat("fixture", 12)),
					"size": 0, "mode": "", "user_id": 0, "group_id": 0, "user_name": "", "group_name": "",
					"access_time": 0, "changed_time": 0, "modified_time": 0, "error": "", "context": "",
					"sha1": "", "sha256": "", "sha512": "", "md5": ""}
			}
			index, err := json.Marshal(files)
			if err != nil {
				t.Fatal(err)
			}
			for name, contents := range map[string][]byte{"getprop.txt": []byte("[persist.sys.timezone]: [Etc/UTC]\n"), "files.json": index} {
				if err := os.WriteFile(filepath.Join(source, name), contents, 0600); err != nil {
					t.Fatal(err)
				}
			}
			r, path, err := ImportAndroidQF(t.Context(), c, source, true)
			if err != nil {
				t.Fatal(err)
			}
			opened, err := vault.Open(path, filepath.Join(c.KeyRoot, r.CaseID+".key"))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := opened.ReadVerified("mvt.analysis.json")
			var result modules.MVTResponse
			if err != nil || json.Unmarshal(raw, &result) != nil || len(result.Outputs["aqf_files.json"]) <= 1<<20 || result.AndroidQF == nil ||
				result.AndroidQF.VerifiedRecords != count+1 {
				failure, _ := opened.ReadVerified("mvt.failure.json")
				t.Fatalf("stock file inventory was not fully compared: %v %s", err, failure)
			}
		})
		t.Run("storage and rooting observations", func(t *testing.T) {
			source := t.TempDir()
			files := map[string]string{
				"getprop.txt":        "[persist.sys.timezone]: [Asia/Yekaterinburg]\n",
				"files.json":         `[{"path":"/data/local/tmp/fixture","context":"","mode":"-rw-r--r--","access_time":1704067200,"changed_time":1704067201,"modified_time":1704067202}]`,
				"mounts.json":        `["/dev/block/dm-1 on /system type ext4 (rw,seclabel)","unsupported mount row"]`,
				"root_binaries.json": `["/synthetic/bin/SU"]`,
				"ps.txt":             "USER PID PPID NAME\nroot 17 1 legacy_fixture\n",
				"processes.txt":      "USER PID PPID NAME\nroot 23 1 current_fixture\n",
				"selinux.txt":        "Permissive\n",
				"logcat.txt":         "06-01 00:00:00.000 I Fixture: preserved log\n",
			}
			for name, value := range files {
				if err := os.WriteFile(filepath.Join(source, name), []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			r, casePath, err := ImportAndroidQF(t.Context(), c, source, true)
			if err != nil {
				t.Fatal(err)
			}
			v, err := vault.Open(casePath, filepath.Join(c.KeyRoot, r.CaseID+".key"))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := v.ReadVerified("mvt.analysis.json")
			var result modules.MVTResponse
			if err != nil || json.Unmarshal(raw, &result) != nil || result.AndroidQF == nil ||
				result.AndroidQF.VerifiedRecords != 5 || result.AndroidQF.UnverifiedFiles != 3 {
				failure, _ := v.ReadVerified("mvt.failure.json")
				t.Fatalf("native MVT storage record coverage differs: %v, %s", err, failure)
			}
			seenSELinux := false
			seenCurrent, seenPrevious := false, false
			for _, check := range r.Checks {
				seenSELinux = seenSELinux || check.ID == "androidqf-selinux-mode" && check.Status == "PARTIAL" &&
					check.ReasonCode == "SELINUX_PERMISSIVE" && len(check.ArtifactSHA256) == 64
				seenCurrent = seenCurrent || check.ID == "androidqf-logcat-current" && check.Status == "COMPLETED" && len(check.ArtifactSHA256) == 64
				seenPrevious = seenPrevious || check.ID == "androidqf-logcat-previous" && check.Status == "NOT_AVAILABLE"
			}
			if !seenSELinux || !seenCurrent || !seenPrevious {
				t.Fatal("SELinux mode or log coverage was missing from the signed report")
			}
			wantedProcessFile, wantedProcess := "ps.txt", "legacy_fixture"
			if c.MVT.Version == mvtNextVersion || c.MVT.Version == mvtNovemberVersion {
				wantedProcessFile, wantedProcess = "processes.txt", "current_fixture"
			}
			for _, row := range result.AndroidQF.Files {
				if row.Path == "mounts.json" && (row.Status != "PARTIAL" || row.UnsupportedLines != 1) {
					t.Fatalf("unparsed mount line not accounted for: %+v", row)
				}
				if (row.Path == "ps.txt" || row.Path == "processes.txt") && (row.Status == "VERIFIED") != (row.Path == wantedProcessFile) {
					t.Fatalf("wrong process module coverage: %+v", row)
				}
			}
			if !strings.Contains(result.Outputs["aqf_files.json"], "2024-01-01 05:00:02.000000") ||
				!strings.Contains(result.Outputs["root_binaries.json"], "/synthetic/bin/SU") ||
				!strings.Contains(result.Outputs["aqf_processes.json"], wantedProcess) {
				t.Fatal("MVT output lacks the known file time, root binary path or expected process")
			}
			wantFindings := map[string]bool{
				result.Inputs["files.json"]: false, result.Inputs["mounts.json"]: false, result.Inputs["root_binaries.json"]: false,
			}
			for _, finding := range result.Findings {
				if _, expected := wantFindings[finding.Artifact]; expected {
					wantFindings[finding.Artifact] = true
				}
			}
			for artifact, cited := range wantFindings {
				if !cited {
					t.Fatalf("original evidence %s was not cited by the engine observation: %+v", artifact, result.Findings)
				}
			}
		})
	}
	f, err := os.Create(filepath.Join(source, "oversized.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate((32 << 20) + 1); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	r, path, err = ImportAndroidQF(context.Background(), c, source, true)
	if err != nil || r == nil || r.Acquisition == nil || r.Acquisition.Saved == nil || !r.Acquisition.Saved.Complete || r.Acquisition.Saved.PreservedFiles != len(inputs)+1 {
		t.Fatalf("large non-APK member was not preserved: %v", err)
	}
	larger, err := vault.Open(path, filepath.Join(c.KeyRoot, r.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	var largeImport acquisition.Import
	raw, err := larger.ReadVerified("androidqf.import.json")
	if err != nil || json.Unmarshal(raw, &largeImport) != nil {
		t.Fatalf("missing large input inventory: %v", err)
	}
	for _, file := range largeImport.Files {
		if file.Path == "oversized.bin" && file.Size == (32<<20)+1 && len(file.Chunks) > 1 && file.Status == "PRESERVED" {
			return
		}
	}
	t.Fatal("large non-APK input was omitted from the original inventory")
}

func TestAndroidQFDevicePropertiesOmitAmbiguousAndUnsafeValues(t *testing.T) {
	fields := androidQFDeviceProperties([]byte("[ro.product.model]: [First]\n[ro.product.model]: [Second]\n" +
		"[ro.product.manufacturer]: [Fixture]\r\n[ro.build.version.release]: [15\u202e]\n" +
		"[ro.build.version.security_patch]: [2026-02-30]\n[ro.serialno]: [PRIVATE]\n"))
	if len(fields) != 1 || fields["manufacturer"] != "Fixture" {
		t.Fatalf("invalid identity value accepted: %v", fields)
	}
}

func checkCapturedPackageInventory(t *testing.T, v *vault.Vault, signerSHA256, apkSHA256 string) {
	t.Helper()
	data, err := v.ReadVerified(qfPackageInventory)
	if err != nil {
		t.Fatal(err)
	}
	var inventory qfPackages
	if err = json.Unmarshal(data, &inventory); err != nil || len(inventory.Packages) != 1 ||
		inventory.InstallerClaims != 1 || inventory.UIDClaims != 1 || inventory.ClassConflicts != 0 ||
		inventory.SignerClaims != 1 || inventory.FilesMatched != 1 || inventory.PathsReported != 1 || inventory.DigestsMissing != 0 || inventory.Unparsed != 0 {
		t.Fatalf("unexpected normalized package inventory: %+v, %v", inventory, err)
	}
	pkg := inventory.Packages[0]
	if pkg.Name != "com.example" || pkg.Installer != "com.example.store" || len(pkg.Files) != 1 {
		t.Fatalf("source package fields did not survive: %+v", pkg)
	}
	if pkg.UID == nil || *pkg.UID != 1010000 || pkg.Disabled == nil || *pkg.Disabled || pkg.System == nil || *pkg.System ||
		pkg.ThirdParty == nil || !*pkg.ThirdParty || pkg.ClassConflict {
		t.Fatalf("source UID and flags did not survive: %+v", pkg)
	}
	file := pkg.Files[0]
	if file.SourceSigner == nil || file.SourceSigner.SHA256 != signerSHA256 || file.SourceVerified == nil || !*file.SourceVerified ||
		file.PreservedAPK == nil || file.PreservedAPK.Occurrences != 1 || file.SourceAPKHash != apkSHA256 || file.SourcePath != "/synthetic/base.apk" {
		t.Fatalf("signer claim and APK byte binding are incomplete: %+v", file)
	}
	apk, err := v.ReadVerified(file.PreservedAPK.Artifact)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(apk)) != apkSHA256 {
		t.Fatal("APK digest does not resolve to the preserved bytes", err)
	}
	metadata, err := v.ReadVerified(inventory.SourceArtifact)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(metadata)) != inventory.SourceSHA256 {
		t.Fatal("package observations lost their original JSON citation", err)
	}
}

func TestAndroidQFPackageStateRetainsContradictoryAndMissingClaims(t *testing.T) {
	const data = `[
	{"name":"org.example","uid":0,"disabled":false,"system":true,"third_party":true},
	{"name":"org.missing","system":null},
	{"name":"org.invalid","uid":"10000","disabled":"false","system":1,"third_party":false},
	{"name":"org.overflow","uid":2147483648}]`
	result := parseQFPackages([]byte(data), acquisition.ImportedFile{Artifact: "fixture.json"}, nil)
	if result == nil || len(result.Packages) != 4 || result.UIDClaims != 1 || result.ClassConflicts != 1 || result.Unparsed != 4 {
		t.Fatalf("unreliable optional claims changed usable source coverage: %+v", result)
	}
	first, missing, invalid := result.Packages[0], result.Packages[1], result.Packages[2]
	if first.UID == nil || *first.UID != 0 || !first.ClassConflict || first.Disabled == nil || *first.Disabled ||
		missing.UID != nil || missing.System != nil || invalid.UID != nil || invalid.Disabled != nil ||
		invalid.System != nil || invalid.ThirdParty == nil || *invalid.ThirdParty {
		t.Fatalf("source claims were erased or inferred: %+v", result.Packages)
	}
}

func TestAndroidQFPackagePathsRemainDeviceClaims(t *testing.T) {
	const data = `[{"name":"org.example","files":[{"path":"/data/app/org.example/base.apk"},
		{"path":"/data/app/org.example/split en.apk"},{"path":42},
		{"path":"/data/app/../base.apk","sha256":"invalid"},{"path":"/bad\npath.apk"}]}]`
	result := parseQFPackages([]byte(data), acquisition.ImportedFile{Artifact: "fixture.json"}, nil)
	if result == nil || len(result.Packages) != 1 || result.PathsReported != 2 || result.DigestsMissing != 4 || result.Unparsed != 4 || result.FilesUnmatched != 5 {
		t.Fatalf("unexpected path and digest coverage: %+v", result)
	}
	files := result.Packages[0].Files
	if len(files) != 5 || files[0].SourcePath != "/data/app/org.example/base.apk" || files[1].SourcePath != "/data/app/org.example/split en.apk" {
		t.Fatal("base and split paths were not preserved")
	}
	for _, file := range files[2:] {
		if file.SourcePath != "" || file.PreservedAPK != nil {
			t.Fatal("an invalid path was normalized or bound to evidence")
		}
	}
}

func TestAndroidQFPackageInventoryRejectsAmbiguityAndKeepsMissingAPK(t *testing.T) {
	source := acquisition.ImportedFile{Artifact: "fixture.json"}
	digest := strings.Repeat("a", 64)
	for _, bad := range []string{
		`[{"name":"com.example","Name":"com.other"}]`,
		`[{"name":"com.example","files":[{"certificate":{"Sha256":"a","sha256":"b"}}]}]`,
		`[{"name":"com.example"}] {}`,
		strings.Repeat("[", 35) + strings.Repeat("]", 35),
	} {
		if got := parseQFPackages([]byte(bad), source, nil); got != nil {
			t.Fatal("ambiguous or unbounded collector metadata was normalized")
		}
	}
	missing := fmt.Sprintf(`[{"name":"com.example","files":[{"local_name":"../../other.apk","sha256":"%s"}]}]`, digest)
	result := parseQFPackages([]byte(missing), source, map[string]qfAPKReference{strings.Repeat("b", 64): {Artifact: "different.apk", Occurrences: 1}})
	if result == nil || result.FilesUnmatched != 1 || result.FilesMatched != 0 || result.Packages[0].Files[0].PreservedAPK != nil {
		t.Fatal("unavailable digest was promoted to a preserved APK reference", result)
	}
}
