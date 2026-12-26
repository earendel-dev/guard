package process

import (
	"context"
	"testing"
	"time"
)

// TestSandboxInvalidLimits rejects unbounded requests before helper execution.
func TestSandboxInvalidLimits(t *testing.T) {
	for _, limits := range []PythonLimits{{}, {MemoryMiB: 999, CPUSeconds: 1, OutputBytes: 1, Timeout: time.Second}, {MemoryMiB: 64, CPUSeconds: 0, OutputBytes: 1, Timeout: time.Second}} {
		if r := RunPythonSandbox(context.Background(), SandboxConfig{}, "unused", "", "unused", "", nil, limits); r.Err == nil {
			t.Fatal("unsafe limits accepted")
		}
	}
}

// TestSandboxRequiresPinnedHelpers never executes an unreviewed fallback interpreter.
func TestSandboxRequiresPinnedHelpers(t *testing.T) {
	r := RunPythonSandbox(context.Background(), SandboxConfig{}, "unused", "", "unused", "", nil, PythonLimits{128, 1, 1024, time.Second})
	if r.Err == nil {
		t.Fatal("missing provenance accepted")
	}
}
