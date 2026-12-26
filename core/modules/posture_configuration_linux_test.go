//go:build linux && amd64

package modules

import (
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/process"
	"os"
	"path/filepath"
	"testing"
)

func TestIsolatedPostureConfigurationControls(t *testing.T) {
	if _, err := os.Stat("/usr/bin/bwrap"); os.IsNotExist(err) && os.Getenv("GUARD_REQUIRE_SANDBOX") != "1" {
		t.Skip("Bubblewrap is required by the Linux isolation job")
	}
	python, err := filepath.EvalSymlinks("/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs("../../modules/android_posture/analyze.py")
	if err != nil {
		t.Fatal(err)
	}
	hash := func(path string) string {
		value, err := broker.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	profile := &process.SandboxConfig{BubblewrapSHA256: hash("/usr/bin/bwrap"), PrlimitSHA256: hash("/usr/bin/prlimit")}
	for _, fixture := range []struct {
		text, state string
		findings    int
	}{
		{"package_verifier_enable=0\n", "DISABLED", 1},
		{"package_verifier_enable=1\n", "ENABLED", 0},
		{"package_verifier_enable=0\npackage_verifier_enable=1\n", "INCONCLUSIVE", 0},
	} {
		result, err := RunPostureWithSandbox(t.Context(), python, hash(python), script, hash(script), map[string]string{"settings-global": fixture.text}, profile)
		if err != nil {
			t.Fatal(err)
		}
		if result.Isolation != "LINUX_NAMESPACE_SECCOMP_RLIMIT" || len(result.Configuration) != 13 || len(result.Findings) != fixture.findings {
			t.Fatal("isolated configuration control failed", result)
		}
		if result.Configuration[0].State != fixture.state {
			t.Fatal("invented configuration interpretation", result.Configuration[0])
		}
		if fixture.findings > 0 && result.Findings[0].Artifact != "settings-global.txt" {
			t.Fatal("finding lost its exact raw source")
		}
		if result.NamespaceCoverage[1].State != "NOT_AVAILABLE" {
			t.Fatal("missing namespace was claimed parsed")
		}
	}
}
