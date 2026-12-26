//go:build linux && amd64

package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func TestLargeAndroidQFFolderPreservesOriginalsAndRunsMVT(t *testing.T) {
	archive := os.Getenv("GUARD_TEST_MVT_RUNTIME")
	if archive == "" || os.Getenv("GUARD_REQUIRE_LARGE_ANDROIDQF") != "1" {
		t.Skip("requires a 140 MiB synthetic acquisition and the reviewed MVT runtime")
	}
	version := os.Getenv("GUARD_TEST_MVT_VERSION")
	if version == "" {
		version = mvtNextVersion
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
	source := filepath.Join(root, "source")
	if err := os.MkdirAll(filepath.Join(source, "apks"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(source, "logs"), 0700); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(source, "logs", "phone.log")
	if err := os.WriteFile(logFile, []byte("passive timestamp fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Date(2024, 5, 17, 8, 9, 10, 640000000, time.UTC)
	if err := os.Chtimes(logFile, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	for file, text := range map[string]string{
		"getprop.txt":   "[ro.product.model]: [Synthetic large fixture]\n",
		"packages.json": `[{"name":"com.example","installer":"org.fixture.store","system":false,"files":[]}]`,
	} {
		if err := os.WriteFile(filepath.Join(source, file), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	wanted := map[string]string{}
	fileIndex := make([]map[string]string, modules.AndroidQFMaxRecords+1)
	for i := range fileIndex {
		fileIndex[i] = map[string]string{"path": fmt.Sprintf("/system/list-fixture/%d", i)}
	}
	index, err := json.Marshal(fileIndex)
	if err != nil {
		t.Fatal(err)
	}
	fileIndexPath := filepath.Join(source, "files.json")
	if err := os.WriteFile(fileIndexPath, index, 0600); err != nil {
		t.Fatal(err)
	}
	wanted["files.json"] = digest(fileIndexPath)
	for index := range 5 {
		name := fmt.Sprintf("apks/inert-%d.bin", index)
		path := filepath.Join(source, filepath.FromSlash(name))
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(28 << 20); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		wanted[name] = digest(path)
	}
	python, _ := filepath.EvalSymlinks("/usr/bin/python3")
	worker, _ := filepath.Abs("../../modules/mvt_offline/analyze.py")
	config := Config{ADB: "MUST_NEVER_RUN", Python: python, PythonSHA256: digest(python), EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"),
		PythonSandbox: &process.SandboxConfig{BubblewrapSHA256: digest("/usr/bin/bwrap"), PrlimitSHA256: digest("/usr/bin/prlimit")},
		MVT:           &modules.MVTConfig{Script: worker, SHA256: digest(worker), Version: version, Runtime: process.PythonRuntime{Archive: archive, SHA256: digest(archive)}},
		IOC:           syntheticIOC(t, filepath.Join(root, "ioc"))}
	verify := func(report *model.Report, path string) {
		t.Helper()
		if report == nil || report.Conclusion != "INCONCLUSIVE" {
			t.Fatal("large saved folder represented as a successful whole-device check")
		}
		v, err := vault.Open(path, filepath.Join(config.KeyRoot, report.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := v.ReadVerified("androidqf.import.json")
		var source acquisition.Import
		if err != nil || json.Unmarshal(raw, &source) != nil || !source.Complete || len(source.Files) != 9 || source.TotalBytes <= 128<<20 {
			t.Fatal("large original inventory incomplete", err)
		}
		var view struct {
			Included         []acquisition.ImportedFile `json:"included"`
			Excluded         []acquisition.ImportedFile `json:"excluded"`
			ExclusionReasons map[string]string          `json:"exclusion_reasons"`
		}
		raw, err = v.ReadVerified(androidQFMVTInputArtifact)
		if err != nil || json.Unmarshal(raw, &view) != nil || len(view.Included) != 3 || len(view.Excluded) != 6 ||
			view.ExclusionReasons["files.json"] != "MVT_FILE_RECORD_ENVELOPE" {
			t.Fatal("MVT input accounting incomplete", err)
		}
		for _, file := range view.Excluded {
			data, err := v.ReadVerified(file.Artifact)
			actual := fmt.Sprintf("%x", sha256.Sum256(data))
			if err != nil || actual != wanted[file.Path] || actual != file.SHA256 {
				t.Fatal("original omitted from the worker was not retained exactly", err, file.Path)
			}
		}
		raw, err = v.ReadVerified("mvt.analysis.json")
		var result modules.MVTResponse
		if err != nil || json.Unmarshal(raw, &result) != nil || !result.Executed || len(result.Inputs) != 3 || len(result.Findings) != 1 {
			failed, _ := v.ReadVerified("mvt.failure.json")
			t.Fatal("MVT did not analyze reviewed metadata from the large folder", err, string(failed))
		}
		var records []struct {
			Path     string `json:"path"`
			Modified string `json:"modified_time"`
		}
		data := result.Outputs["aqf_log_timestamps.json"]
		if json.Unmarshal([]byte(data), &records) != nil || len(records) != 1 || records[0].Path != "acquisition/logs/phone.log" || records[0].Modified != "2024-05-17 08:09:10.640000" {
			t.Fatalf("physical log timestamp not retained: %q", data)
		}
		expectedDigest := fmt.Sprintf("%x", sha256.Sum256(raw))
		raw, err = v.ReadVerified(androidQFLogTimesArtifact)
		var comparison androidQFLogTimes
		if err != nil || json.Unmarshal(raw, &comparison) != nil || comparison.MVTSHA256 != expectedDigest ||
			comparison.TimeBasis != "FOLDER_UTC" || len(comparison.Rows) != 1 || comparison.Rows[0].Status != "VERIFIED" ||
			comparison.Rows[0].Source != stamp.Format(time.RFC3339Nano) {
			t.Fatalf("log timestamp comparison was not verified: %s, %v", raw, err)
		}
	}
	report, imported, err := ImportAndroidQF(t.Context(), config, source, true)
	if err != nil {
		t.Fatal(err)
	}
	verify(report, imported)
	if err := os.Rename(source, source+"-offline"); err != nil {
		t.Fatal(err)
	}
	replayed, path, err := Reanalyze(t.Context(), config, imported, filepath.Join(config.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	verify(replayed, path)
}
