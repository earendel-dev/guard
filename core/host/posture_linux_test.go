//go:build linux

package host

import (
	"context"
	"testing"
)

func TestActualLinuxPostureRetainsUnknownTrustAndKernelScope(t *testing.T) {
	r := map[string]any{"trust": "UNKNOWN", "mode": "installed"}
	assessLinux(context.Background(), r)
	if r["trust"] != "UNKNOWN" || r["kernel"] == nil {
		t.Fatal(r)
	}
	rows := r["checks"].([]HostObservation)
	if len(rows) != len(linuxProbes)+7 {
		t.Fatal("silent omission", rows)
	}
	for _, row := range rows {
		if row.Status == "" || row.Source == "" {
			t.Fatal(row)
		}
	}
	if r["mode"] == "WSL2" && r["windows_host_assessment"] != "NOT_AVAILABLE" {
		t.Fatal("guest claimed host trust", r)
	}
}
