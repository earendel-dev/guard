package process

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"
)

// TestHelperProcess provides bounded deterministic crash and timeout fixtures.
func TestHelperProcess(t *testing.T) {
	mode := os.Getenv("GUARD_PROCESS_FIXTURE")
	if mode == "" {
		return
	}
	switch mode {
	case "listing", "overflow":
		os.Stdout.Write([]byte("/vendor/fixture\n"))
		size := 128 << 10
		if mode == "overflow" {
			size = (1 << 20) + 1
		}
		os.Stderr.Write(bytes.Repeat([]byte("w"), size))
	case "binary":
		os.Stdout.Write([]byte{0, 255, 10, 13})
		os.Stderr.Write([]byte("diagnostic"))
	case "hang":
		time.Sleep(time.Minute)
	case "flood":
		os.Stdout.Write(bytes.Repeat([]byte("x"), 1024*1024))
	case "crash":
		os.Exit(3)
	default:
		os.Stdout.Write([]byte("ok"))
	}
	os.Exit(0)
}

// TestLimits verifies crash isolation, cancellation and bounded output using real children.
func TestLimits(t *testing.T) {
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"ok", "flood", "crash", "hang"} {
		t.Setenv("GUARD_PROCESS_FIXTURE", mode)
		timeout := 3 * time.Second
		if mode == "hang" {
			timeout = 100 * time.Millisecond
		}
		r := Run(context.Background(), exe, []string{"-test.run=^TestHelperProcess$"}, nil, 100, timeout)
		switch mode {
		case "ok":
			if r.Err != nil || string(r.Output) != "ok" {
				t.Fatal(r.Err, string(r.Output))
			}
		case "flood":
			if !r.Truncated || len(r.Output) != 100 {
				t.Fatal("output bound failed")
			}
		case "crash", "hang":
			if r.Err == nil {
				t.Fatal("failed child accepted")
			}
		}
	}
	if Run(context.Background(), exe, nil, nil, 0, time.Second).Err == nil {
		t.Fatal("invalid limits accepted")
	}
}

func TestBinaryCaptureSeparatesDiagnostics(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GUARD_PROCESS_FIXTURE", "binary")
	result := RunBinary(t.Context(), executable, []string{"-test.run=^TestHelperProcess$"})
	if result.Err != nil || result.Truncated || !bytes.Equal(result.Output, []byte{0, 255, 10, 13}) || string(result.Stderr) != "diagnostic" {
		t.Fatal(result)
	}
}

func TestFileInventoryDiagnosticLimits(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-test.run=^TestHelperProcess$"}
	t.Setenv("GUARD_PROCESS_FIXTURE", "listing")
	if r := RunBinary(t.Context(), self, args); r.Err != nil || !r.Truncated || len(r.Stderr) != 64<<10 {
		t.Fatal("changed regular diagnostics", r.Err)
	}
	if r := RunAndroidQFFileList(t.Context(), self, args); r.Err != nil || r.Truncated || len(r.Stderr) != 128<<10 || string(r.Output) != "/vendor/fixture\n" {
		t.Fatal("lost folder diagnostics", r.Err)
	}
	t.Setenv("GUARD_PROCESS_FIXTURE", "overflow")
	if r := RunAndroidQFFileList(t.Context(), self, args); r.Err != nil || !r.Truncated || len(r.Stderr) != 1<<20 {
		t.Fatal("missing upper bound", r.Err)
	}
}
