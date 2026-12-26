//go:build linux && amd64

package investigation

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func TestDiskImageExtractAndScanMBRExt4(t *testing.T) {
	runtime := os.Getenv("GUARD_TEST_DISK_RUNTIME")
	if runtime == "" {
		t.Skip("reviewed Sleuth Kit runtime not supplied")
	}
	root := t.TempDir()
	c := syntheticDEXScanConfig(t, root)
	body := []byte("GUARD_INERT_FILE_INSIDE_EXT4")
	configureWholeFileFixtureRules(t, &c, body)
	hash, err := integrity.Digest(runtime)
	if err != nil {
		t.Fatal(err)
	}
	c.DiskImageRuntime = &process.PythonRuntime{Archive: runtime, SHA256: hash}
	c.Python, err = filepath.EvalSymlinks("/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	c.PythonSHA256, err = integrity.Digest(c.Python)
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(root, "source")
	if err := os.MkdirAll(filepath.Join(source, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "nested", "inert.txt"), body, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/outside-evidence", filepath.Join(source, "symlink")); err != nil {
		t.Fatal(err)
	}
	volume := filepath.Join(root, "ext4.img")
	const volumeSize = 8 << 20
	if output, err := exec.Command("/usr/sbin/mkfs.ext4", "-q", "-d", source, "--", volume, "8192").CombinedOutput(); err != nil {
		t.Fatalf("could not build inert EXT4: %v %s", err, output)
	}
	raw, err := os.ReadFile(volume)
	if err != nil || len(raw) != volumeSize {
		t.Fatal("unexpected fixture partition size", len(raw), err)
	}
	const offset = 2048 * 512
	payload := make([]byte, offset+len(raw))
	payload[510], payload[511], payload[450] = 0x55, 0xaa, 0x83
	binary.LittleEndian.PutUint32(payload[454:], offset/512)
	binary.LittleEndian.PutUint32(payload[458:], uint32(len(raw)/512))
	copy(payload[offset:], raw)
	image := filepath.Join(root, "saved.img")
	if err := os.WriteFile(image, payload, 0600); err != nil {
		t.Fatal(err)
	}
	report, casePath, err := AnalyzeDiskImage(t.Context(), c, image, true)
	if err != nil {
		t.Fatal(err)
	}
	check := func(report *model.Report, casePath string) {
		t.Helper()
		opened, err := vault.Open(casePath, filepath.Join(c.KeyRoot, report.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := opened.ReadVerified("disk-image.files.json")
		var extraction acquisition.Import
		if err != nil || json.Unmarshal(raw, &extraction) != nil || !extraction.Complete || len(extraction.Files) != 1 {
			t.Fatalf("expected one regular file in the supported region: %v %s %+v", err, raw, report.Checks)
		}
		file := extraction.Files[0]
		preserved, err := opened.ReadVerified(file.Artifact)
		if file.Path != "region-0001/nested/inert.txt" || string(preserved) != string(body) || err != nil {
			t.Fatalf("file could not be attributed to its partition: %+v %v", file, err)
		}
		service := New(Config{})
		if _, err := service.OpenSavedCase(t.Context(), casePath, filepath.Join(c.KeyRoot, report.CaseID+".key")); err != nil {
			t.Fatal(err)
		}
		for _, engine := range c.NativeEngines {
			id := "disk-image-files-" + engine.Kind
			rows := checkNativeHashLinks(t, opened, report, id)
			if len(rows) != 1 || rows[0].Status != "COMPLETED" || rows[0].ArtifactSHA256 != file.SHA256 {
				t.Fatalf("file scan %s did not cover the extracted file: %+v", engine.Kind, rows)
			}
			view, err := service.ScannerFiles(t.Context(), report.CaseID, id, "disk-image-files."+engine.Kind+".json")
			if err != nil || view == nil || len(view.Files) != 1 || view.Files[0].Path != file.Path {
				t.Fatalf("file-level report did not open verified results for %s: %+v %v", engine.Kind, view, err)
			}
		}
	}
	check(report, casePath)
	if err = os.Remove(image); err != nil {
		t.Fatal(err)
	}
	replay, replayPath, err := Reanalyze(t.Context(), c, casePath, filepath.Join(c.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	check(replay, replayPath)
}

func TestDiskImageExtractAPFSPublicFixture(t *testing.T) {
	runtime, image := os.Getenv("GUARD_TEST_DISK_RUNTIME"), os.Getenv("GUARD_TEST_APFS_IMAGE")
	if runtime == "" || image == "" {
		t.Skip("Sleuth Kit public APFS test image and reviewed runtime required")
	}
	root := t.TempDir()
	hash := func(path string) string {
		t.Helper()
		digest, err := integrity.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	python, err := filepath.EvalSymlinks("/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	c := Config{
		Python: python, PythonSHA256: hash(python),
		EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"),
		PythonSandbox:    &process.SandboxConfig{BubblewrapSHA256: hash("/usr/bin/bwrap"), PrlimitSHA256: hash("/usr/bin/prlimit")},
		DiskImageRuntime: &process.PythonRuntime{Archive: runtime, SHA256: hash(runtime)},
	}
	report, path, err := AnalyzeDiskImage(t.Context(), c, image, true)
	if err != nil {
		t.Fatal(err)
	}
	if report.Acquisition.Saved.OriginalSHA256 != "842fe27f7f479cb28bb5d5907d03bdb7bca1e86899b988ccec18987fd3545845" {
		t.Fatal("unexpected public APFS fixture")
	}
	opened, err := vault.Open(path, filepath.Join(c.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := opened.ReadVerified("disk-image.files-coverage.json")
	var coverage diskFileCoverage
	if err != nil || json.Unmarshal(raw, &coverage) != nil || len(coverage.Regions) != 1 ||
		coverage.Regions[0].OpenedVolumes != 3 || coverage.Regions[0].Status != "READABLE" {
		t.Fatalf("APFS volume coverage incomplete: %v %s %+v", err, raw, report.Checks)
	}
	raw, err = opened.ReadVerified("disk-image.files.json")
	var extracted acquisition.Import
	if err != nil || json.Unmarshal(raw, &extracted) != nil || !extracted.Complete {
		t.Fatal("APFS file inventory incomplete", err)
	}
	for _, file := range extracted.Files {
		if file.Path == "region-0000/volume-0001/test2.txt" &&
			file.SHA256 == "efd2c46f61d312c1fb880ffc0589759eff34403864f93d376c7c3b7d816528b5" {
			return
		}
	}
	t.Fatal("expected APFS file and content digest missing")
}
