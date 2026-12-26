//go:build linux && amd64

package engines

import (
	"bytes"
	"context"
	"fmt"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/process"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestActualYaraXAPIIsolationAndFailureBoundaries(t *testing.T) {
	runtime := os.Getenv("GUARD_TEST_YARAX_RUNTIME")
	if runtime == "" {
		if os.Getenv("GUARD_REQUIRE_YARAX") == "1" {
			t.Fatal("required runtime absent")
		}
		t.Skip("pinned optional YARA-X runtime required")
	}
	digest := func(path string) string {
		hash, err := integrity.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return hash
	}
	script, _ := filepath.Abs("../../modules/yara_x/analyze.py")
	python, _ := filepath.EvalSymlinks("/usr/bin/python3")
	rules := filepath.Join(t.TempDir(), "rules.yar")
	if err := os.WriteFile(rules, []byte(`rule Synthetic {strings:$a="GUARD_YARAX_MARKER" condition:$a}`), 0600); err != nil {
		t.Fatal(err)
	}
	c := CapturedConfig{Kind: "yara-x", ExecutableSHA256: digest(python), Python: python, Script: script, ScriptSHA256: digest(script), Runtime: process.PythonRuntime{Archive: runtime, SHA256: digest(runtime)}, RulesPath: rules, RulesSHA256: digest(rules), RulesFormat: "yar", Publisher: "Synthetic fixture", Version: "1.25.0", License: "CC0-1.0", Expires: time.Now().Add(time.Hour)}
	profile := process.SandboxConfig{BubblewrapSHA256: digest("/usr/bin/bwrap"), PrlimitSHA256: digest("/usr/bin/prlimit")}
	inputs := map[string][]byte{"positive.bin": []byte("GUARD_YARAX_MARKER"), "negative.bin": []byte("negative synthetic bytes"), "empty.bin": {}}
	large := bytes.Repeat([]byte("x"), 32<<20)
	copy(large[len(large)-len("GUARD_YARAX_MARKER"):], "GUARD_YARAX_MARKER")
	inputs["large.bin"] = large
	r := ScanCaptured(context.Background(), profile, c, inputs, time.Now())
	if r.Status != "COMPLETED" || len(r.Artifacts) != 4 || len(r.Findings) != 2 {
		t.Fatal(r)
	}
	for _, field := range []string{"rules", "script", "runtime", "python"} {
		t.Run(field, func(t *testing.T) {
			bad := c
			switch field {
			case "rules":
				bad.RulesSHA256 = strings.Repeat("0", 64)
			case "script":
				bad.ScriptSHA256 = strings.Repeat("0", 64)
			case "runtime":
				bad.Runtime.SHA256 = strings.Repeat("0", 64)
			case "python":
				bad.ExecutableSHA256 = strings.Repeat("0", 64)
			}
			if got := ScanCaptured(context.Background(), profile, bad, inputs, time.Now()); got.Status == "COMPLETED" || len(got.Findings) > 0 {
				t.Fatal("bad pin accepted", got)
			}
		})
	}
	for _, source := range []string{`include "/etc/passwd" rule bad {condition:true}`, `rule broken { condition: }`} {
		os.WriteFile(rules, []byte(source), 0600)
		c.RulesSHA256 = digest(rules)
		if got := ScanCaptured(context.Background(), profile, c, inputs, time.Now()); got.Status != "FAILED" || len(got.Findings) > 0 {
			t.Fatal("invalid/external rules accepted", got)
		}
	}
	t.Run("more_than_1000_matches", func(t *testing.T) {
		var source strings.Builder
		const count = 1005
		for i := range count {
			fmt.Fprintf(&source, "rule Fixture_%04d {condition: filesize == 3}\n", i)
		}
		if err := os.WriteFile(rules, []byte(source.String()), 0600); err != nil {
			t.Fatal(err)
		}
		fixture := c
		fixture.RulesSHA256 = digest(rules)
		for _, kind := range []string{"yara-x", "yara"} {
			fixture.Kind = kind
			if kind == "yara" {
				fixture.ExecutableSHA256 = digest("/usr/bin/yara")
			}
			got := ScanCaptured(t.Context(), profile, fixture, map[string][]byte{"fixture.bin": []byte("abc")}, time.Now())
			if got.Status != "COMPLETED" || len(got.Artifacts) != 1 || len(got.Artifacts[0].Matches) != count {
				t.Errorf("%s: status %s, findings %d, errors %v", kind, got.Status, len(got.Findings), got.Errors)
			}
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := ScanCaptured(ctx, profile, c, inputs, time.Now()); got.Status == "COMPLETED" {
		t.Fatal("cancelled engine completed")
	}
}
