// Package host collects bounded host observations without asserting independent trust.
package host

import (
	"context"
	"github.com/earendel-dev/guard/core/broker"
	"os"
	"runtime"
)

// Assess uses documented read interfaces and marks unimplemented attestation UNKNOWN.
func Assess(ctx context.Context) map[string]any {
	r := map[string]any{"os": runtime.GOOS, "arch": runtime.GOARCH, "go": runtime.Version(), "trust": "UNKNOWN", "mode": "installed", "limitations": []string{"In-OS observations cannot attest a compromised kernel or hypervisor.", "Measured boot, injection detection, drivers and complete persistence coverage are not implemented."}}
	if exe, e := os.Executable(); e == nil {
		if hash, e := broker.Digest(exe); e == nil {
			r["executable_sha256"] = hash
		}
	}
	if runtime.GOOS == "windows" {
		assessWindows(ctx, r)
	} else if runtime.GOOS == "linux" {
		assessLinux(ctx, r)
	}
	return r
}
