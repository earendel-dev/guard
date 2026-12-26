//go:build linux && amd64

package modules

import (
	"context"
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/process"
	"os"
	"path/filepath"
	"testing"
)

// TestSandboxCannotFallBack verifies selected isolation failure cannot execute the analyzer.
func TestSandboxCannotFallBack(t *testing.T) {
	python, e := filepath.EvalSymlinks("/usr/bin/python3")
	if e != nil {
		t.Fatal(e)
	}
	script := filepath.Join(t.TempDir(), "module.py")
	os.WriteFile(script, []byte(`print('{"schema":1,"status":"COMPLETED","device":{},"isolation":"FORGED"}')`), 0600)
	ph, _ := broker.Digest(python)
	sh, _ := broker.Digest(script)
	response, e := RunPosture(context.Background(), python, ph, script, sh, map[string]string{})
	if e != nil || response.Isolation != "TRUSTED_PROCESS_ONLY" {
		t.Fatal("module-controlled isolation claim accepted", e)
	}
	if _, e = RunPostureWithSandbox(context.Background(), python, ph, script, sh, map[string]string{}, &process.SandboxConfig{}); e == nil {
		t.Fatal("failed sandbox fell back to ordinary execution")
	}
}
