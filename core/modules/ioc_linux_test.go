//go:build linux && amd64

package modules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/process"
)

func TestIsolatedIOCRequiresTheInstalledIdentityAndWholeDomain(t *testing.T) {
	if os.Getenv("GUARD_REQUIRE_SANDBOX") != "1" {
		t.Skip("requires the enrolled Linux sandbox fixture")
	}
	python := os.Getenv("GUARD_TEST_PYTHON")
	if python == "" {
		python = "/usr/bin/python3"
	}
	python, err := filepath.EvalSymlinks(python)
	if err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs("../../modules/ioc/analyze.py")
	if err != nil {
		t.Fatal(err)
	}
	digest := func(path string) string {
		t.Helper()
		hash, err := integrity.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return hash
	}
	profile := &process.SandboxConfig{BubblewrapSHA256: digest("/usr/bin/bwrap"), PrlimitSHA256: digest("/usr/bin/prlimit")}
	bundle := json.RawMessage(`{"objects":[
		{"type":"indicator","id":"package","pattern":"[android-app:package_name = 'com.fixture']"},
		{"type":"indicator","id":"domain","pattern":"[domain-name:value = 'indicator.example']"}
	]}`)
	pythonHash, scriptHash := digest(python), digest(script)
	for _, tc := range []struct {
		name, expectedStatus string
		artifacts            map[string]string
		findings, unassessed int
	}{
		{"positive", "COMPLETED", map[string]string{"packages": "package:android\npackage:com.fixture", "network": "https://Indicator.Example/path"}, 2, 0},
		{"benign references", "COMPLETED", map[string]string{"packages": "package:/data/app/com.fixture/base.apk=com.reader installer=com.fixture uid:10001", "network": "https://safe.example/indicator.example https://indicator.example@safe.example/"}, 0, 0},
		{"missing package list", "PARTIAL", map[string]string{"network": "package:com.fixture"}, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := RunIOC(t.Context(), python, pythonHash, script, scriptHash, profile, bundle, tc.artifacts, nil, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if result.Status != tc.expectedStatus || result.Unassessed != tc.unassessed || result.Isolation != "LINUX_NAMESPACE_SECCOMP_RLIMIT" || len(result.Findings) != tc.findings {
				t.Fatalf("invalid isolated coverage: %+v", result)
			}
			if tc.findings != 0 && (result.Findings[0].Artifact != "packages.txt" || result.Findings[1].Artifact != "network.txt") {
				t.Fatalf("invalid citations: %+v", result.Findings)
			}
		})
	}
	t.Run("package identity and file observations stay separate", func(t *testing.T) {
		bundle := json.RawMessage(`{"objects":[
            {"type":"indicator","id":"package","pattern":"[app:id = 'org.example.app']"},
            {"type":"indicator","id":"filename","pattern":"[file:name = 'base.apk']"},
            {"type":"indicator","id":"directory","pattern":"[file:path = '/data/app/fixture']"},
            {"type":"indicator","id":"address","pattern":"[email-addr:value = 'example@domain.example']"}
        ]}`)
		inputs := map[string]string{
			"packages":    "package:/data/app/fixture/base.apk=org.example.app",
			"permissions": "    codePath=/data/app/fixture",
			"logcat":      "from=<example@domain.example>",
		}
		r, err := RunIOC(t.Context(), python, pythonHash, script, scriptHash, profile, bundle, inputs, nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if r.Status != "PARTIAL" || r.Unassessed != 3 || len(r.Findings) != 4 || len(r.PackageMatches) != 1 || len(r.PackageFileMatches) != 2 ||
			r.PackageMatches[r.Findings[0].ID] != "org.example.app" ||
			r.PackageFileMatches[r.Findings[1].ID] != "file:name" || r.Findings[1].Artifact != "packages.txt" ||
			r.PackageFileMatches[r.Findings[2].ID] != "file:path" || r.Findings[2].Artifact != "permissions.txt" ||
			r.Findings[3].Artifact != "logcat.txt" {
			t.Fatal("mixing reference and identity scopes")
		}
	})
}
