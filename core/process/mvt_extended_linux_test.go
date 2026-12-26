//go:build linux && amd64

package process

import (
	"context"
	"encoding/json"
	"github.com/earendel-dev/guard/core/integrity"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRealMVTExtended(t *testing.T) {
	runtimePath := os.Getenv("GUARD_TEST_MVT_RUNTIME")
	if runtimePath == "" {
		t.Skip("optional reviewed MVT runtime required")
	}
	profile, python := sandboxFixture(t)
	script, _ := filepath.Abs("../../modules/mvt_offline/analyze.py")
	scriptHash, err := integrity.Digest(script)
	if err != nil {
		t.Fatal(err)
	}
	runtimeHash, err := integrity.Digest(runtimePath)
	if err != nil {
		t.Fatal(err)
	}
	artifacts := map[string]string{
		"properties": "[ro.product.model]: [Synthetic]\n", "packages": "package:com.example\n",
		"settings-global": "package_verifier_enable=0\nunsupported continuation\n", "settings-secure": "accessibility_enabled=1\n",
		"settings-system": "screen_brightness=100\n", "processes": "USER PID PPID NAME\nshell 123 1 benign.synthetic\n",
	}
	for _, invalid := range []bool{false, true} {
		if invalid {
			artifacts["processes"] = "PID UNKNOWN\n123 ignored\n"
		}
		input, err := json.Marshal(map[string]any{"schema": 1, "artifacts": artifacts, "bundle": map[string]any{"type": "bundle", "id": "bundle--ccfdb201-aad2-46a0-9a11-7667e7997c42", "objects": []any{}}})
		if err != nil {
			t.Fatal(err)
		}
		out := RunPythonPluginSandbox(context.Background(), profile, python, pythonPin(t, python), script, scriptHash, input, PythonLimits{MemoryMiB: 512, CPUSeconds: 30, OutputBytes: 4 << 20, Timeout: time.Minute}, PythonRuntime{Archive: runtimePath, SHA256: runtimeHash})
		if invalid {
			if out.Err == nil {
				t.Fatal("unsupported process columns silently accepted")
			}
			continue
		}
		if out.Err != nil || out.Truncated {
			t.Fatalf("MVT failed: %v %s", out.Err, out.Output)
		}
		var result struct {
			UnsupportedSettingLines int               `json:"unsupported_setting_lines"`
			Executed                bool              `json:"executed"`
			Inputs                  map[string]string `json:"inputs"`
			Outputs                 map[string]string `json:"outputs"`
			Findings                []struct {
				Artifact string `json:"artifact"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(out.Output, &result); err != nil {
			t.Fatal(err)
		}
		if !result.Executed || len(result.Inputs) != 6 || result.UnsupportedSettingLines != 1 {
			t.Fatal("missing execution/input accounting", string(out.Output))
		}
		if result.Outputs["aqf_settings.json"] == "" || result.Outputs["aqf_processes.json"] == "" {
			t.Fatal("MVT did not parse expanded inputs", string(out.Output))
		}
		matched := false
		for _, finding := range result.Findings {
			if finding.Artifact == "mvt.input-manifest.json" {
				matched = true
			}
		}
		if !matched {
			t.Fatal("dangerous setting observation missing", string(out.Output))
		}
	}
}
