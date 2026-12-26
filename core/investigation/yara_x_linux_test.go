//go:build linux && amd64

package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func TestActualYaraXImportSurvivesIndependentYaraFailure(t *testing.T) {
	runtime := os.Getenv("GUARD_TEST_YARAX_RUNTIME")
	if runtime == "" {
		if os.Getenv("GUARD_REQUIRE_YARAX") == "1" {
			t.Fatal("required YARA-X runtime absent")
		}
		t.Skip("optional YARA-X runtime required")
	}
	hash := func(path string) string {
		h, e := integrity.Digest(path)
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "marker.bin"), []byte("GUARD_YARAX_MARKER"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "clean.bin"), []byte("clean test input"), 0600); err != nil {
		t.Fatal(err)
	}
	rules := filepath.Join(root, "rules.yar")
	os.WriteFile(rules, []byte(`rule Synthetic {strings:$a="GUARD_YARAX_MARKER" condition:$a}`), 0600)
	broken := filepath.Join(root, "broken.yar")
	os.WriteFile(broken, []byte(`rule broken {condition: }`), 0600)
	python, _ := filepath.EvalSymlinks("/usr/bin/python3")
	script, _ := filepath.Abs("../../modules/yara_x/analyze.py")
	c := Config{EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"), PythonSandbox: &process.SandboxConfig{BubblewrapSHA256: hash("/usr/bin/bwrap"), PrlimitSHA256: hash("/usr/bin/prlimit")}, NativeEngines: []engines.CapturedConfig{
		{Kind: "yara-x", Python: python, ExecutableSHA256: hash(python), Script: script, ScriptSHA256: hash(script), Runtime: process.PythonRuntime{Archive: runtime, SHA256: hash(runtime)}, RulesPath: rules, RulesSHA256: hash(rules), RulesFormat: "yar", Publisher: "Synthetic", Version: "1.25.0", License: "CC0-1.0", Expires: time.Now().Add(time.Hour)},
		{Kind: "yara", ExecutableSHA256: hash("/usr/bin/yara"), RulesPath: broken, RulesSHA256: hash(broken), RulesFormat: "yar", Publisher: "Synthetic", Version: "test", License: "CC0-1.0", Expires: time.Now().Add(time.Hour)},
	}}
	r, path, err := ImportAndroidQF(context.Background(), c, source, true)
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[string]string{}
	for _, check := range r.Checks {
		statuses[check.ID] = check.Status
	}
	if statuses["yara-x"] != "COMPLETED" || statuses["yara"] != "PARTIAL" {
		t.Fatal("independent worker outcomes lost", statuses)
	}
	caseVault, err := vault.Open(path, filepath.Join(c.KeyRoot, r.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []importedScan
	readYaraXCaseJSON(t, caseVault, "androidqf.yara-x.json", &rows)
	if len(rows) != 2 || rows[0].Status != "COMPLETED" || rows[1].Status != "COMPLETED" || rows[0].Result == "" || rows[0].Result != rows[1].Result {
		t.Fatal("import files did not share one verified scan", rows)
	}
	var scan engines.CapturedResult
	readYaraXCaseJSON(t, caseVault, rows[0].Result, &scan)
	if len(scan.Artifacts) != 2 || scan.Status != "COMPLETED" || len(scan.Findings) != 1 {
		t.Fatal("the batch did not account for both inputs and the single inert match", scan)
	}
	found := false
	for _, finding := range r.Findings {
		if finding.Title == "YARA-X rule match" && finding.Artifact == scan.Findings[0].Artifact && finding.ID == scan.Findings[0].ID {
			found = true
		}
	}
	if !found {
		t.Fatal("actual YARA-X detection absent")
	}
	if _, err = vault.Verify(path); err != nil {
		t.Fatal(err)
	}
	if err = vault.Export(path, filepath.Join(root, "complete.zip")); err != nil {
		t.Fatal(err)
	}
	batchVault, err := vault.New(filepath.Join(root, "scheduled"), c.KeyRoot)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := scheduleNative(context.Background(), c, batchVault, map[string][]byte{"marker.bin": []byte("GUARD_YARAX_MARKER")}, nil)
	if err != nil || batch.Results["yara-x"].Status != "COMPLETED" || batch.Results["yara"].Status != "FAILED" {
		t.Fatal("scheduled workers not independent", batch, err)
	}

	t.Run("retry-failed-batch", func(t *testing.T) {
		var rules strings.Builder
		// The current adapter retains 10,000 matches. Force the batch
		// past that envelope so this fixture still exercises independent retry.
		for i := 0; i < 10001; i++ {
			fmt.Fprintf(&rules, "rule Excess_%d { strings: $a = \"GUARD_YARAX_MARKER\" condition: $a }\n", i)
		}
		rulesPath := filepath.Join(root, "excess.yar")
		if err := os.WriteFile(rulesPath, []byte(rules.String()), 0600); err != nil {
			t.Fatal(err)
		}
		config := c.NativeEngines[0]
		config.RulesPath, config.RulesSHA256 = rulesPath, hash(rulesPath)
		var inputs []acquisition.ImportedFile
		for _, name := range []string{"marker.bin", "clean.bin"} {
			data, err := os.ReadFile(filepath.Join(source, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := batchVault.Put(name, data); err != nil {
				t.Fatal(err)
			}
			inputs = append(inputs, acquisition.ImportedFile{Artifact: name, Size: int64(len(data)), SHA256: hash(filepath.Join(source, name))})
		}
		var report model.Report
		rows, err := scanImportedNativeFiles(t.Context(), c, &report, batchVault, config, inputs, "native.large")
		if err != nil || len(rows) != 2 || rows[0].Status != "FAILED" || rows[1].Status != "COMPLETED" || rows[0].Result == rows[1].Result || len(report.Findings) != 0 {
			t.Fatal("failed file affected accounting for a separate file", rows, err)
		}
		var batchFailure, single engines.CapturedResult
		readYaraXCaseJSON(t, batchVault, "qf.yara-x.0000.batch.json", &batchFailure)
		readYaraXCaseJSON(t, batchVault, rows[1].Result, &single)
		if batchFailure.Status != "FAILED" || len(single.Artifacts) != 1 || single.Artifacts[0].Artifact != "clean.bin" || single.Artifacts[0].SHA256 != hash(filepath.Join(source, "clean.bin")) {
			t.Fatal("diagnostics or independently verified input accounting missing", batchFailure.Status, single.Artifacts)
		}
		for i, row := range rows {
			data, err := batchVault.ReadVerified(row.Result)
			if err != nil || row.ArtifactSHA256 != inputs[i].SHA256 || row.ResultSHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
				t.Fatal("individual retry is missing its exact source or result link", row, err)
			}
		}
	})
}

func readYaraXCaseJSON(t *testing.T, v *vault.Vault, artifact string, result any) {
	t.Helper()
	data, err := v.ReadVerified(artifact)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, result); err != nil {
		t.Fatal(err)
	}
}
