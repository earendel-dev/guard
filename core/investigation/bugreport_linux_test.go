//go:build linux && amd64

package investigation

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func TestActualMVTBugreportPreservationReplayAndIndependentFailure(t *testing.T) {
	runtimeArchive := os.Getenv("GUARD_TEST_MVT_RUNTIME")
	if runtimeArchive == "" {
		if os.Getenv("GUARD_REQUIRE_BUGREPORT") == "1" {
			t.Fatal("required MVT runtime missing")
		}
		t.Skip("optional pinned MVT runtime required")
	}
	version := os.Getenv("GUARD_TEST_MVT_VERSION")
	if version == "" {
		version = mvtNextVersion
	}
	hash := func(path string) string {
		value, err := integrity.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	for _, variant := range []string{"positive", "negative", "invalid-primary", "wrong-version"} {
		t.Run(variant, func(t *testing.T) {
			root := t.TempDir()
			pkg := "com.example"
			if variant == "negative" {
				pkg = "org.guard.syntheticbenign"
			}
			text := "------ SYSTEM PROPERTIES ------\n[persist.sys.timezone]: [UTC]\n[ro.product.vendor.model]: [Syntheticguard]\n[ro.build.version.security_patch]: [2026-11-01]\n------ DUMPSYS ------\nDUMP OF SERVICE package:\nPackages:\n  Package [" + pkg + "] (123abc):\n    userId=10001\n    versionCode=1 minSdk=23 targetSdk=35\n    versionName=1.0\n    timeStamp=2026-11-28 00:00:00\n------ END ------\n"
			pointer := "bugreport-synthetic.txt"
			if variant == "invalid-primary" {
				pointer = "../../outside"
			}
			files := map[string][]byte{"main_entry.txt": []byte(pointer), "bugreport-synthetic.txt": []byte(text), "instructions.py": []byte(`raise RuntimeError("EVIDENCE_MUST_NEVER_EXECUTE")`)}
			var buffer bytes.Buffer
			writer := zip.NewWriter(&buffer)
			for name, data := range files {
				header := &zip.FileHeader{Name: name, Method: zip.Deflate}
				header.SetModTime(time.Date(2025, 7, 1, 12, 34, 56, 0, time.UTC))
				file, err := writer.CreateHeader(header)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = file.Write(data); err != nil {
					t.Fatal(err)
				}
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			original := append([]byte(nil), buffer.Bytes()...)
			path := filepath.Join(root, "bugreport.zip")
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Fatal(err)
			}
			python, _ := filepath.EvalSymlinks("/usr/bin/python3")
			script, _ := filepath.Abs("../../modules/mvt_offline/analyze.py")
			c := Config{ADB: "MUST_NEVER_RUN", Python: python, PythonSHA256: hash(python), EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"), PythonSandbox: &process.SandboxConfig{BubblewrapSHA256: hash("/usr/bin/bwrap"), PrlimitSHA256: hash("/usr/bin/prlimit")}, MVT: &modules.MVTConfig{Script: script, SHA256: hash(script), Version: version, Runtime: process.PythonRuntime{Archive: runtimeArchive, SHA256: hash(runtimeArchive)}}, IOC: syntheticIOC(t, filepath.Join(root, "ioc"))}
			if variant == "wrong-version" {
				c.MVT.Version = "wrong-version"
			}
			if variant == "positive" {
				rules := filepath.Join(root, "broken.yar")
				if err := os.WriteFile(rules, []byte(`rule broken { condition: }`), 0600); err != nil {
					t.Fatal(err)
				}
				c.NativeEngines = []engines.CapturedConfig{{Kind: "yara", ExecutableSHA256: hash("/usr/bin/yara"), RulesPath: rules, RulesSHA256: hash(rules), RulesFormat: "yar", Publisher: "Synthetic", Version: "fixture", License: "CC0-1.0", Expires: time.Now().Add(time.Hour)}}
			}
			if _, _, err := ImportBugreport(context.Background(), c, path, false); err == nil {
				t.Fatal("missing consent accepted")
			}
			r, casePath, err := ImportBugreport(context.Background(), c, path, true)
			if err != nil {
				t.Fatal(err)
			}
			keys, _ := filepath.Glob(filepath.Join(c.KeyRoot, "*.key"))
			if len(keys) != 1 {
				t.Fatal("unexpected owner key count")
			}
			opened, err := vault.Open(casePath, keys[0])
			if err != nil {
				t.Fatal(err)
			}
			raw, err := opened.ReadVerified("bugreport.import.json")
			if err != nil {
				t.Fatal(err)
			}
			var imported acquisition.Import
			if err = json.Unmarshal(raw, &imported); err != nil || imported.Format != acquisition.FormatBugreport || !imported.Complete {
				t.Fatal("invalid saved inventory", err)
			}
			archive, err := snapshotBugreport(context.Background(), imported, opened)
			if err != nil {
				t.Fatal(err)
			}
			retained := make([]byte, archive.Size())
			_, err = archive.ReadAt(retained, 0)
			archive.Close()
			if err != nil || !bytes.Equal(original, retained) {
				t.Fatal("original ZIP timestamps/bytes changed", err)
			}
			mvtStatus, yaraStatus := "", ""
			for _, check := range r.Checks {
				if check.ID == "mvt" {
					mvtStatus = check.Status
				}
				if check.ID == "yara" {
					yaraStatus = check.Status
				}
			}
			if variant == "invalid-primary" || variant == "wrong-version" {
				if mvtStatus != "FAILED" {
					t.Fatalf("invalid MVT execution accepted: %s", mvtStatus)
				}
				if _, err := opened.ReadVerified("mvt.failure.json"); err != nil {
					t.Fatal("failure diagnostics missing", err)
				}
			} else {
				if mvtStatus == "FAILED" {
					failure, _ := opened.ReadVerified("mvt.failure.json")
					t.Log(string(failure))
				}
				if mvtStatus != "PARTIAL" || r.Conclusion != "INCONCLUSIVE" {
					t.Fatalf("scope inflated: %s %s", mvtStatus, r.Conclusion)
				}
				raw, err = opened.ReadVerified("mvt.analysis.json")
				if err != nil {
					t.Fatal(err)
				}
				var analysis modules.MVTResponse
				if err = json.Unmarshal(raw, &analysis); err != nil || analysis.Mode != "BUGREPORT_IMPORT" || !analysis.Executed || analysis.Bugreport == nil || analysis.Bugreport.ArchiveSHA256 != imported.Container.SHA256 {
					t.Fatal("MVT accounting missing", err)
				}
				extracted := false
				for _, output := range analysis.Outputs {
					if strings.Contains(output, "Syntheticguard") {
						extracted = true
					}
				}
				if !extracted {
					t.Fatal("actual MVT did not parse properties")
				}
				if (len(analysis.Findings) > 0) != (variant == "positive") {
					t.Fatalf("wrong IOC outcome: %+v", analysis.Findings)
				}
				if variant == "positive" && yaraStatus != "PARTIAL" {
					t.Fatalf("independent YARA failure lost: %s", yaraStatus)
				}
			}
			if _, err = vault.Verify(casePath); err != nil {
				t.Fatal(err)
			}
			if err = vault.Export(casePath, filepath.Join(root, "complete.zip")); err != nil {
				t.Fatal(err)
			}
			if err = os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if variant == "positive" {
				replayed, replayPath, err := Reanalyze(context.Background(), c, casePath, keys[0])
				if err != nil || len(replayed.Findings) == 0 {
					t.Fatal("replay lost saved source", err)
				}
				if _, err = vault.Verify(replayPath); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
