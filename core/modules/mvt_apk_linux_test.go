//go:build linux && amd64

package modules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/process"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestActualMVTCapturedAPKDigests(t *testing.T) {
	runtime := os.Getenv("GUARD_TEST_MVT_RUNTIME")
	if runtime == "" {
		t.Skip("reviewed optional MVT runtime required")
	}
	hash := func(path string) string {
		value, err := integrity.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return value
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
	digest := sha256.Sum256([]byte("inert captured APK fixture bytes"))
	digestString := hex.EncodeToString(digest[:])
	bundle := json.RawMessage(`{"type":"bundle","id":"bundle--ccfdb201-aad2-46a0-9a11-7667e7997c42","objects":[{"type":"indicator","spec_version":"2.1","id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c42","created":"2026-11-27T00:00:00Z","modified":"2026-11-27T00:00:00Z","valid_from":"2026-11-27T00:00:00Z","name":"Synthetic captured hash","pattern_type":"stix","pattern":"[file:hashes.'SHA-256' = '` + digestString + `']"}]}`)
	artifacts := map[string]string{"properties": "[ro.product.model]: [Synthetic]\n", "packages": "package:com.example\n"}
	artifacts["settings-secure"] = sampleProfile + "\nenabled_accessibility_services=test\nunknown continuation\n"
	for _, positive := range []bool{true, false} {
		provided := digestString
		if !positive {
			other := sha256.Sum256([]byte("different inert fixture"))
			provided = hex.EncodeToString(other[:])
		}
		files := []MVTAPKFile{{Package: "com.example", Artifact: "apk.0001.apk", SHA256: provided}}
		result, err := RunMVTWithAPKs(t.Context(), python, hash(python), config, profile, bundle, artifacts, files)
		if err != nil {
			var failure *ExecutionError
			if errors.As(err, &failure) {
				t.Fatal("synthetic MVT execution failed", err, string(failure.Output))
			}
			t.Fatal("actual MVT digest analysis failed", err)
		}
		if !result.Executed || len(result.Inputs) != 4 || result.Inputs["guard/apk_metadata.json"] != "apk.inventory.json" || result.PackageCoverage == nil || result.PackageCoverage.CapturedAPKFiles != 1 {
			t.Fatal("MVT omitted captured digest accounting", result)
		}
		var rows []struct{ Name, Value string }
		if json.Unmarshal([]byte(result.Outputs["aqf_settings.json"]), &rows) != nil || len(rows) != 2 || rows[0].Name != "wifi_defaultap_profile" || !strings.Contains(rows[0].Value, `\n    vendor_spec_ssid=test\n}`) || rows[1].Name != "enabled_accessibility_services" || result.JoinedSecureProfiles != 1 || result.UnsupportedSettingLines != 1 || !strings.HasPrefix(artifacts["settings-secure"], sampleProfile) {
			t.Fatal("secure profile or unsupported continuation lost")
		}
		if positive && (len(result.Findings) != 1 || result.Findings[0].Artifact != "mvt.input-manifest.json") {
			t.Fatal("MVT did not match the preserved digest with its linked source", result.Findings)
		}
		if !positive && len(result.Findings) != 0 {
			t.Fatal("unrelated digest became an indicator match", result.Findings)
		}
	}
	if _, err := RunMVTWithAPKs(t.Context(), python, hash(python), config, profile, bundle, artifacts, []MVTAPKFile{{Package: "com.example", Artifact: "../escape", SHA256: digestString}}); err == nil {
		t.Fatal("invalid artifact identity accepted")
	}
	t.Run("certificate_only", func(t *testing.T) {
		cert := &MVTCertificate{MD5: strings.Repeat("a", 32), SHA1: strings.Repeat("b", 40), SHA256: strings.Repeat("c", 64)}
		file := MVTAPKFile{Package: "com.example", Artifact: "apk.0001.apk", SHA256: digestString, Certificate: cert}
		for _, val := range []string{cert.MD5, cert.SHA1, cert.SHA256, strings.Repeat("d", 64)} {
			kind := map[int]string{32: "md5", 40: "sha1", 64: "sha256"}[len(val)]
			b := strings.Replace(string(bundle), "file:hashes.'SHA-256'", "app:cert."+kind, 1)
			b = strings.Replace(b, digestString, val, 1)
			result, err := RunMVTWithAPKs(t.Context(), python, hash(python), config, profile, json.RawMessage(b), artifacts, []MVTAPKFile{file})
			if err != nil || result.PackageCoverage == nil || result.PackageCoverage.VerifiedCertificates != 1 {
				t.Fatal("certificate accounting", kind, err)
			}
			want := 1
			if val == strings.Repeat("d", 64) {
				want = 0
			}
			if len(result.Findings) != want {
				t.Fatal("certificate alert mismatch", kind, len(result.Findings), want)
			}
		}
		cert.SHA256 = "invalid"
		if _, err := RunMVTWithAPKs(t.Context(), python, hash(python), config, profile, bundle, artifacts, []MVTAPKFile{file}); err == nil {
			t.Fatal("malformed digest accepted")
		}
	})
	t.Run("complete_inventory", func(t *testing.T) {
		files := make([]MVTAPKFile, MVTAPKDigestEntries)
		var packages strings.Builder
		for i := range files {
			name := fmt.Sprintf("com.fixture.%s.app%04d", strings.Repeat("p", 190), i)
			fmt.Fprintln(&packages, "package:"+name)
			files[i] = MVTAPKFile{Package: name, Artifact: fmt.Sprintf("apk.%04d.apk", i), SHA256: fmt.Sprintf("%064x", i)}
		}
		files[len(files)-1].SHA256 = digestString
		// Simulate a larger signed collection together with a full APK inventory.
		expanded := json.RawMessage(strings.Replace(string(bundle), `"objects":[`, `"description":"`+strings.Repeat("x", 4<<20)+`","objects":[`, 1))
		result, err := RunMVTWithAPKs(t.Context(), python, hash(python), config, profile, expanded, map[string]string{"packages": packages.String()}, files)
		if err != nil || result.PackageCoverage == nil || result.PackageCoverage.CapturedAPKFiles != len(files) || len(result.Findings) != 1 {
			var failure *ExecutionError
			if errors.As(err, &failure) && len(failure.Output) < 4096 {
				t.Logf("synthetic MVT diagnostics: %s", failure.Output)
			}
			t.Fatalf("complete digest inventory or the final indicator match was lost: %v", err)
		}
	})
}
