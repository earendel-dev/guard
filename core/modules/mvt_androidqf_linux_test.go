//go:build linux && amd64

package modules

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/process"
)

func TestActualMVTAndroidQFNegativeAndParserAccounting(t *testing.T) {
	runtime := os.Getenv("GUARD_TEST_MVT_RUNTIME")
	if runtime == "" {
		t.Skip("reviewed MVT runtime required")
	}
	hash := func(path string) string {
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
	script, err := filepath.Abs("../../modules/mvt_offline/analyze.py")
	if err != nil {
		t.Fatal(err)
	}
	version := os.Getenv("GUARD_TEST_MVT_VERSION")
	if version == "" {
		version = MVTReviewedVersion
	}
	config := MVTConfig{Script: script, SHA256: hash(script), Version: version, Runtime: process.PythonRuntime{Archive: runtime, SHA256: hash(runtime)}}
	profile := &process.SandboxConfig{BubblewrapSHA256: hash("/usr/bin/bwrap"), PrlimitSHA256: hash("/usr/bin/prlimit")}
	bundle := json.RawMessage(`{"type":"bundle","id":"bundle--ccfdb201-aad2-46a0-9a11-7667e7997c42","objects":[{"type":"indicator","spec_version":"2.1","id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c42","created":"2026-11-27T00:00:00Z","modified":"2026-11-27T00:00:00Z","valid_from":"2026-11-27T00:00:00Z","name":"Synthetic package control","pattern_type":"stix","pattern":"[app:id = 'com.fixture.target']"}]}`)
	for _, variant := range []string{"positive", "negative", "crlf", "partial-process", "malformed", "ambiguous", "unsupported"} {
		t.Run(variant, func(t *testing.T) {
			pkg := "com.fixture.other"
			if variant == "positive" {
				pkg = "com.fixture.target"
			}
			files := map[string][]byte{
				"getprop.txt":         []byte("[ro.product.model]: [Synthetic]\n"),
				"packages.json":       []byte(fmt.Sprintf(`[{"name":%q,"installer":null,"system":false,"files":[]}]`, pkg)),
				"settings_global.txt": []byte("adb_enabled=1\n"),
				"ps.txt":              []byte("USER PID PPID NAME\nshell 123 1 fixture-process\n"),
				"unknown.bin":         {0, 255, 1},
			}
			if variant == "crlf" {
				files["getprop.txt"] = []byte("[ro.product.model]: [Synthetic\r\nmultiline]\r\n")
			}
			if variant == "partial-process" {
				files["ps.txt"] = append(files["ps.txt"], []byte("shell malformed 1 ignored-process\n")...)
			}
			if variant == "malformed" {
				files["packages.json"] = []byte(`[{"name":`)
			}
			if variant == "ambiguous" {
				files["other/packages.json"] = files["packages.json"]
			}
			if variant == "unsupported" {
				files = map[string][]byte{"unknown.bin": {0, 255, 1}}
			}
			inputs, hashes := map[string]string{}, map[string]string{}
			archive, err := process.NewEvidenceArchive(t.Context(), func(writer io.Writer) error {
				stream := tar.NewWriter(writer)
				for name, data := range files {
					inputs[name] = "saved." + name
					hashes[name] = fmt.Sprintf("%x", sha256.Sum256(data))
					if err := stream.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
						return err
					}
					if _, err := stream.Write(data); err != nil {
						return err
					}
				}
				return stream.Close()
			})
			if err != nil {
				t.Fatal(err)
			}
			defer archive.Close()
			result, err := RunMVTImported(t.Context(), python, hash(python), config, profile, bundle, inputs, hashes, archive)
			if variant == "malformed" || variant == "ambiguous" || variant == "unsupported" {
				if err == nil {
					t.Fatal("unaccountable parser input accepted")
				}
				return
			}
			if err != nil {
				var failure *ExecutionError
				if errors.As(err, &failure) {
					t.Fatal(err, string(failure.Output))
				}
				t.Fatal(err)
			}
			if !result.Executed || result.AndroidQF == nil || result.AndroidQF.VerifiedRecords != 4 || result.AndroidQF.UnverifiedFiles != 1 || len(result.AndroidQF.Files) != 5 {
				t.Fatal("lost parser coverage", result)
			}
			if variant == "positive" && (len(result.Findings) != 1 || result.Findings[0].Artifact != inputs["packages.json"]) {
				t.Fatal("positive control lost source link", result.Findings)
			}
			if variant != "positive" && (len(result.Findings) != 0 || result.Outputs["alerts.json"] != "") {
				t.Fatal("negative control invented alerts or findings")
			}
			if variant == "partial-process" {
				found := false
				for _, row := range result.AndroidQF.Files {
					if row.Path == "ps.txt" {
						found = row.Status == "PARTIAL" && row.UnsupportedLines == 1 && row.Records == 1
					}
				}
				if !found {
					t.Fatal("unsupported process row became complete coverage")
				}
			}
		})
	}
}
