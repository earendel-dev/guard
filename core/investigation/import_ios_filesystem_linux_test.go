//go:build linux && amd64

package investigation

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func TestActualIOSFilesystemImportAndReplay(t *testing.T) {
	archive := os.Getenv("GUARD_TEST_MVT_RUNTIME")
	version := os.Getenv("GUARD_TEST_MVT_VERSION")
	if version == "" {
		version = mvtNextVersion
	}
	if archive == "" {
		if os.Getenv("GUARD_REQUIRE_IOS") == "1" {
			t.Fatal("actual iOS filesystem MVT runtime required")
		}
		t.Skip("actual MVT runtime not configured")
	}
	digest := func(path string) string {
		t.Helper()
		sha, err := integrity.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return sha
	}
	root := t.TempDir()
	selected := filepath.Join(root, "source")
	const relative = "export/private/var/mobile/Library/Safari/History.db"
	database := filepath.Join(selected, filepath.FromSlash(relative))
	if err := os.MkdirAll(filepath.Dir(database), 0700); err != nil {
		t.Fatal(err)
	}
	const populate = `import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db:
 db.execute('CREATE TABLE history_items(id INTEGER PRIMARY KEY, url TEXT)')
 db.execute('CREATE TABLE history_visits(id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, redirect_source INTEGER, redirect_destination INTEGER)')
 db.execute("INSERT INTO history_items VALUES (1, 'https://guard-fs-fixture.example.invalid/article')")
 db.execute('INSERT INTO history_visits VALUES (3,1,637804800.5,NULL,NULL)')
 db.execute("INSERT INTO history_items VALUES (2, 'https://guard-fs-fixture.example.invalid.invalid/control')")
 db.execute('INSERT INTO history_visits VALUES (4,2,637804801,NULL,NULL)')`
	if out, err := exec.Command("/usr/bin/python3", "-I", "-c", populate, database).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	expectedHash := digest(database)
	python, _ := filepath.EvalSymlinks("/usr/bin/python3")
	worker, _ := filepath.Abs("../../modules/mvt_offline/analyze.py")
	bundle := json.RawMessage(`{"type":"bundle","id":"bundle--ccfdb201-aad2-46a0-9a11-7667e7997c42","objects":[{"type":"indicator","spec_version":"2.1","id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c45","created":"2026-11-27T00:00:00Z","modified":"2026-11-27T00:00:00Z","valid_from":"2026-11-27T00:00:00Z","name":"Synthetic saved filesystem","pattern_type":"stix","pattern":"[domain-name:value = 'guard-fs-fixture.example.invalid']"}]}`)
	config := Config{ADB: "MUST_NEVER_RUN", Python: python, PythonSHA256: digest(python), EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"),
		PythonSandbox: &process.SandboxConfig{BubblewrapSHA256: digest("/usr/bin/bwrap"), PrlimitSHA256: digest("/usr/bin/prlimit")},
		MVT:           &modules.MVTConfig{Script: worker, SHA256: digest(worker), Version: version, Runtime: process.PythonRuntime{Archive: archive, SHA256: digest(archive)}},
		IOC:           syntheticIOCWithBundle(t, filepath.Join(root, "ioc"), bundle)}
	if _, _, err := ImportIOSFilesystem(t.Context(), config, selected, false); err == nil {
		t.Fatal("saved filesystem import bypassed owner consent")
	}
	check := func(report *model.Report, casePath string) {
		t.Helper()
		if report == nil || report.Conclusion != "INCONCLUSIVE" {
			t.Fatal("saved source incorrectly represented as a complete phone check")
		}
		opened, err := vault.Open(casePath, filepath.Join(config.KeyRoot, report.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := opened.ReadVerified("ios-filesystem.import.json")
		var saved acquisition.Import
		if err != nil || json.Unmarshal(raw, &saved) != nil || !saved.Complete || saved.Format != acquisition.FormatIOSFilesystem || len(saved.Files) != 1 ||
			saved.Files[0].Path != relative || saved.Files[0].SHA256 != expectedHash {
			t.Fatal("filesystem source inventory changed", err, string(raw))
		}
		raw, err = opened.ReadVerified("mvt.analysis.json")
		var result modules.MVTResponse
		if err != nil || json.Unmarshal(raw, &result) != nil || !result.Executed || result.Mode != "IOS_FILESYSTEM_IMPORT" || result.FilesystemRoot != "export" || result.Backup != nil {
			diagnostic, _ := opened.Read("mvt.failure.json")
			t.Fatal("isolated filesystem command did not produce verified scope", err, string(diagnostic), report.Checks)
		}
		if !bytes.Contains([]byte(result.Outputs["safari_history.json"]), []byte("guard-fs-fixture.example.invalid")) || len(result.Findings) == 0 {
			t.Fatal("actual MVT did not detect the expected saved Safari record", result.Outputs)
		}
		var matched int
		for _, finding := range report.Findings {
			if finding.Assessment != nil && finding.Assessment.AnalysisArtifact == "mvt.analysis.json" {
				ref := finding.Assessment.OutputReference
				if finding.Artifact != saved.Files[0].Artifact || ref == nil || ref.SourcePath != relative {
					t.Fatalf("report lost the filesystem database reference: %+v", finding)
				}
				matched++
			}
		}
		raw, err = opened.ReadVerified(iosMVTDomainReviewArtifact)
		var review iosMVTDomainReview
		if err != nil || json.Unmarshal(raw, &review) != nil || matched != 1 || len(result.Findings) != 2 || len(review.Mismatches) != 1 || review.Mismatches[0].OriginalKey == "" {
			t.Fatalf("filesystem browser control failed: %d findings, %+v, %v", matched, review, err)
		}
	}
	report, path, err := ImportIOSFilesystem(t.Context(), config, selected, true)
	if err != nil {
		t.Fatal(err)
	}
	check(report, path)
	zipPath := filepath.Join(root, "saved-filesystem.zip")
	file, err := os.OpenFile(zipPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	entry, err := writer.Create(relative)
	if err != nil {
		t.Fatal(err)
	}
	preserved, err := os.ReadFile(database)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write(preserved); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	zipReport, zipCase, err := ImportIOSFilesystem(t.Context(), config, zipPath, true)
	if err != nil {
		t.Fatal(err)
	}
	check(zipReport, zipCase)
	zipRestore := filepath.Join(root, "restored-zip")
	receipt, err := vault.RestoreBackup(t.Context(), zipCase, filepath.Join(config.KeyRoot, zipReport.CaseID+".key"), zipRestore, true)
	if err != nil || receipt.Status != "COMPLETE" || digest(filepath.Join(zipRestore, "original-ios-filesystem.zip")) != digest(zipPath) {
		t.Fatalf("filesystem ZIP recovery did not preserve exact source bytes: %+v, %v", receipt, err)
	}
	if err := os.Rename(selected, selected+"-offline"); err != nil {
		t.Fatal(err)
	}
	again, replay, err := Reanalyze(t.Context(), config, path, filepath.Join(config.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	check(again, replay)

	t.Run("image containing an iOS filesystem tree", func(t *testing.T) {
		diskRuntime := os.Getenv("GUARD_TEST_DISK_RUNTIME")
		if diskRuntime == "" {
			t.Skip("reviewed disk reader required")
		}
		c := config
		c.DiskImageRuntime = &process.PythonRuntime{Archive: diskRuntime, SHA256: digest(diskRuntime)}
		image := filepath.Join(root, "ios-files-in-image.img")
		content := filepath.Join(selected+"-offline", "export")
		if out, err := exec.Command("/usr/sbin/mkfs.ext4", "-q", "-d", content, "--", image, "8192").CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
		checkImage := func(r *model.Report, casePath string) {
			t.Helper()
			if r.Acquisition.Method != diskImageAnalysisMethod || r.Conclusion != "INCONCLUSIVE" {
				t.Fatalf("disk analysis lost its original scope: %+v", r.Acquisition)
			}
			opened, err := vault.Open(casePath, filepath.Join(c.KeyRoot, r.CaseID+".key"))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := opened.ReadVerified("ios-filesystem.import.json")
			var input acquisition.Import
			expected := "private/var/mobile/Library/Safari/History.db"
			if err != nil || json.Unmarshal(raw, &input) != nil || len(input.Files) != 1 ||
				input.Files[0].Path != expected || input.Files[0].ArchivePath != "region-0000/"+expected ||
				input.Files[0].SHA256 != expectedHash {
				t.Fatalf("MVT input was not derived from the exact image file: %s %v", raw, err)
			}
			raw, err = opened.ReadVerified("mvt.analysis.json")
			var result modules.MVTResponse
			if err != nil || json.Unmarshal(raw, &result) != nil || !result.Executed ||
				!strings.Contains(result.Outputs["safari_history.json"], "guard-fs-fixture.example.invalid") {
				t.Fatalf("MVT did not inspect the extracted Safari database: %v %+v", err, r.Checks)
			}
		}
		r, path, err := AnalyzeDiskImage(t.Context(), c, image, true)
		if err != nil {
			t.Fatal(err)
		}
		checkImage(r, path)
		sourceSHA := digest(image)
		if err := os.Remove(image); err != nil {
			t.Fatal(err)
		}
		r, path, err = Reanalyze(t.Context(), c, path, filepath.Join(c.KeyRoot, r.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		checkImage(r, path)
		dest := filepath.Join(root, "restored-ios-tree-image")
		if _, err := vault.RestoreBackup(t.Context(), path, filepath.Join(c.KeyRoot, r.CaseID+".key"), dest, true); err != nil ||
			digest(filepath.Join(dest, "original-image.img")) != sourceSHA {
			t.Fatal("original image was not recoverable after MVT replay", err)
		}
	})

	t.Run("large ZIP browser databases", func(t *testing.T) {
		const chrome = "private/var/mobile/Containers/Data/Application/00000000-1234-0000-0000-000000000000/Library/Application Support/Google/Chrome/Default/History"
		const firefox = "private/var/mobile/profile.profile/browser.db"
		browserZIP := filepath.Join(root, "large-filesystem.zip")
		const prepare = `
import pathlib, sqlite3, sys, tempfile, zipfile
out, chrome_name, firefox_name = sys.argv[1:]
with tempfile.TemporaryDirectory() as tmp:
    chrome, firefox = [pathlib.Path(tmp) / name for name in ('chrome.db', 'firefox.db')]
    host = 'guard-fs-fixture.example.invalid'
    with sqlite3.connect(chrome) as db:
        db.execute('CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT)')
        db.execute('CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER)')
        db.executemany('INSERT INTO urls VALUES (?,?)', (
            (i, 'https://benign.example.invalid/browser-history/' + str(i)) for i in range(1, 12000)))
        db.executemany('INSERT INTO visits VALUES (?,?,?,0)', (
            (i, i, 13253932800000000 + 1000000 * i) for i in range(1, 12001)))
        db.execute('INSERT INTO urls VALUES (12000,?)', ('https://' + host + '/chrome',))
    with sqlite3.connect(firefox) as db:
        db.execute('CREATE TABLE history(id INTEGER PRIMARY KEY, url TEXT, title TEXT)')
        db.execute('CREATE TABLE visits(id INTEGER PRIMARY KEY, date INTEGER, siteID INTEGER, is_local INTEGER, type INTEGER)')
        db.execute('INSERT INTO history VALUES (1,?,?)', ('https://' + host + '/firefox', 'Fixture'))
        db.execute('INSERT INTO visits VALUES (1,1609459200000000,1,1,1)')
    with zipfile.ZipFile(out, 'w') as archive:
        archive.write(chrome, 'export/' + chrome_name)
        archive.write(firefox, 'export/' + firefox_name)
        with archive.open('export/private/var/mobile/ignored.bin', 'w') as filler:
            block = bytes(1024 * 1024)
            for offset in range(161):
                filler.write(block)
`
		if out, err := exec.Command("/usr/bin/python3", "-I", "-c", prepare, browserZIP, chrome, firefox).CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
		checkBrowsers := func(report *model.Report, casePath string) {
			t.Helper()
			if report.Conclusion != "INCONCLUSIVE" {
				t.Fatal("saved filesystem was represented as a complete phone check")
			}
			opened, err := vault.Open(casePath, filepath.Join(config.KeyRoot, report.CaseID+".key"))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := opened.ReadVerified("ios-filesystem.import.json")
			var saved acquisition.Import
			if err != nil || json.Unmarshal(raw, &saved) != nil || !saved.Complete || saved.Container == nil ||
				saved.IOSZIPProjection != nil || len(saved.Files) != 3 ||
				saved.Files[0].Path != "export/"+chrome || saved.Files[2].Path != "export/"+firefox ||
				saved.Files[1].Path != "export/private/var/mobile/ignored.bin" || len(saved.Files[1].Chunks) == 0 {
				t.Fatalf("large browser ZIP coverage is wrong: %s (%v)", raw, err)
			}
			raw, err = opened.ReadVerified("mvt.analysis.json")
			var result modules.MVTResponse
			if err != nil || json.Unmarshal(raw, &result) != nil || !result.Executed {
				t.Fatal("MVT did not run against the preserved browser databases", err)
			}
			chromeOutput := result.Outputs["chrome_history.json"]
			var visits []struct {
				ID int `json:"visit_id"`
			}
			if len(chromeOutput) <= 2<<20 {
				t.Fatal("Chrome output did not cross the former aggregate result limit")
			}
			if json.Unmarshal([]byte(chromeOutput), &visits) != nil || len(visits) != 12000 || visits[len(visits)-1].ID != 12000 {
				t.Fatal("stock MVT history lost a record or the last visit")
			}
			for module, path := range map[string]string{"chrome_history": "/chrome", "firefox_history": "/firefox"} {
				for _, file := range []string{module + ".json", module + "_detected.json"} {
					if !bytes.Contains([]byte(result.Outputs[file]), []byte("guard-fs-fixture.example.invalid"+path)) {
						t.Fatalf("stock MVT did not retain %s for the exact fixture URL", file)
					}
				}
			}
		}
		report, casePath, err := ImportIOSFilesystem(t.Context(), config, browserZIP, true)
		if err != nil {
			t.Fatal(err)
		}
		checkBrowsers(report, casePath)
		if err = os.Rename(browserZIP, browserZIP+".moved"); err != nil {
			t.Fatal(err)
		}
		derivative, replayDir, err := Reanalyze(t.Context(), config, casePath, filepath.Join(config.KeyRoot, report.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		checkBrowsers(derivative, replayDir)
		restored := filepath.Join(root, "restored-large-filesystem")
		derivativeKey := filepath.Join(config.KeyRoot, derivative.CaseID+".key")
		if _, err := vault.RestoreBackup(t.Context(), replayDir, derivativeKey, restored, true); err != nil {
			t.Fatal(err)
		}
		if digest(filepath.Join(restored, "original-ios-filesystem.zip")) != digest(browserZIP+".moved") {
			t.Fatal("large iOS filesystem ZIP changed when restored from its derivative")
		}
	})
}
