//go:build linux && amd64

package process

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
)

// TestRealMVTPlugin requires a deliberately prepared runtime; tests never install optional code.
func TestRealMVTPlugin(t *testing.T) {
	runtimePath := os.Getenv("GUARD_TEST_MVT_RUNTIME")
	if runtimePath == "" {
		t.Skip("optional MVT runtime not explicitly enrolled")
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
	packageLines := []string{
		"package:/data/app/com.example/base.apk=com.example installer=com.example.store uid:1001",
		"package:com.reader installer=com.example",
		"package:com.ambiguous installer=com.one installer=com.two",
		"package:com.nostore installer=null",
		"package:com.duplicate installer=com.first",
		"package:com.duplicate installer=com.second",
		"package:malformed=com.example",
	}
	input, err := json.Marshal(map[string]any{
		"schema": 1,
		"artifacts": map[string]string{
			"properties": "[ro.product.model]: [Synthetic]\n",
			"packages":   strings.Join(packageLines, "\r\n") + "\r\n",
		},
		"bundle": json.RawMessage(`{
			"type":"bundle", "id":"bundle--ccfdb201-aad2-46a0-9a11-7667e7997c42",
			"objects":[{
				"type":"indicator", "spec_version":"2.1",
				"id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c42",
				"created":"2026-11-27T00:00:00Z", "modified":"2026-11-27T00:00:00Z",
				"valid_from":"2026-11-27T00:00:00Z", "name":"Synthetic",
				"pattern_type":"stix", "pattern":"[app:id = 'com.example']"
			}]
		}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	limits := PythonLimits{MemoryMiB: 512, CPUSeconds: 30, OutputBytes: 4 << 20, Timeout: time.Minute}
	out := RunPythonPluginSandbox(context.Background(), profile, python, pythonPin(t, python), script, scriptHash, input, limits, PythonRuntime{Archive: runtimePath, SHA256: runtimeHash})
	if out.Err != nil || out.Truncated {
		t.Fatalf("real MVT sandbox failed: %v %s", out.Err, out.Output)
	}
	var result struct {
		Status   string `json:"status"`
		Findings []struct {
			Artifact string `json:"artifact"`
		} `json:"findings"`
		Outputs                 map[string]string `json:"outputs"`
		UnsupportedPackageLines int               `json:"unsupported_package_lines"`
		PackageCoverage         struct {
			Packages             int `json:"packages"`
			ReportedInstallers   int `json:"reported_installers"`
			InvalidInstallerRows int `json:"invalid_installer_rows"`
		} `json:"package_coverage"`
	}
	if err = json.Unmarshal(out.Output, &result); err != nil {
		t.Fatal(err, string(out.Output))
	}
	if result.Status != "PARTIAL" || len(result.Findings) != 1 || result.Findings[0].Artifact != "packages.txt" || result.Outputs["alerts.json"] == "" {
		t.Fatal("MVT did not correlate the captured package and actual indicator", string(out.Output))
	}
	if result.PackageCoverage.Packages != 5 || result.PackageCoverage.ReportedInstallers != 2 || result.PackageCoverage.InvalidInstallerRows != 1 || result.UnsupportedPackageLines != 2 {
		t.Fatalf("unexpected installer coverage: %+v", result.PackageCoverage)
	}
	var packages []struct {
		Name      string  `json:"name"`
		Installer *string `json:"installer"`
	}
	if err = json.Unmarshal([]byte(result.Outputs["guard.metadata.packages.json"]), &packages); err != nil || len(packages) != 5 ||
		packages[0].Name != "com.example" || packages[0].Installer == nil || *packages[0].Installer != "com.example.store" ||
		packages[2].Installer != nil || packages[3].Installer != nil || packages[4].Installer != nil {
		t.Fatal("adapter package inventory did not account for installer coverage", packages, err)
	}
	out = RunPythonPluginSandbox(context.Background(), profile, python, pythonPin(t, python), script, scriptHash, input, limits, PythonRuntime{Archive: runtimePath, SHA256: strings.Repeat("0", 64)})
	if out.Err == nil {
		t.Fatal("modified MVT dependency runtime accepted")
	}
}
