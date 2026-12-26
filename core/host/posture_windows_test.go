//go:build windows

package host

import (
	"context"
	"testing"
)

func TestActualWindowsPostureKeepsExplicitInventoryWithoutTrustPromotion(t *testing.T) {
	r := map[string]any{"trust": "UNKNOWN"}
	assessWindows(context.Background(), r)
	rows, ok := r["checks"].([]WindowsObservation)
	if !ok || len(rows) != 18 || r["trust"] != "UNKNOWN" {
		t.Fatal("missing explicit Windows inventory")
	}
	observed := 0
	for _, row := range rows {
		if row.Status == "OBSERVED" || row.Status == "PARTIAL" {
			observed++
		}
	}
	if observed == 0 {
		t.Fatal("no actual Windows provider observation completed", r["observation_status"])
	}
}
