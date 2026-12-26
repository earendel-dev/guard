package host

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"io"
	"os"
	"time"

	"github.com/earendel-dev/guard/core/process"
)

//go:embed windows_probe.ps1
var windowsProbe string

var windowsIDs = []string{"secure_boot", "tpm", "defender", "firewall", "device_guard", "operating_system", "security_services", "services", "drivers", "scheduled_tasks", "startup_entries", "administrators", "rdp_policy", "security_logs"}

type WindowsObservation struct {
	ID     string          `json:"id"`
	Source string          `json:"source,omitempty"`
	Status string          `json:"status"`
	Value  json.RawMessage `json:"value"`
}

// Completed rows are retained even if a later provider hangs or the total
// deadline expires. Missing/invalid rows never become successful observations.
func parseWindowsPosture(out process.Result) ([]WindowsObservation, string) {
	expected := map[string]bool{}
	for _, id := range windowsIDs {
		expected[id] = true
	}
	found := map[string]WindowsObservation{}
	status := "OBSERVED"
	if out.Err != nil || out.Truncated {
		status = "PARTIAL"
	}
	for _, line := range bytes.Split(out.Output, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var row WindowsObservation
		decoder := json.NewDecoder(bytes.NewReader(line))
		decoder.DisallowUnknownFields()
		err := decoder.Decode(&row)
		var trailing any
		validStatus := row.Status == "OBSERVED" || row.Status == "PARTIAL" || row.Status == "NOT_AVAILABLE" || row.Status == "LIMIT_EXCEEDED"
		var values []json.RawMessage
		if err != nil || decoder.Decode(&trailing) != io.EOF || len(line) > 32768 || !expected[row.ID] || !validStatus || json.Unmarshal(row.Value, &values) != nil || values == nil || len(values) > 256 {
			status = "PARTIAL"
			continue
		}
		if _, duplicate := found[row.ID]; duplicate {
			found[row.ID] = WindowsObservation{ID: row.ID, Status: "INVALID", Value: json.RawMessage("[]")}
			status = "PARTIAL"
			continue
		}
		found[row.ID] = row
		if row.Status != "OBSERVED" {
			status = "PARTIAL"
		}
	}
	rows := make([]WindowsObservation, 0, len(windowsIDs)+4)
	for _, id := range windowsIDs {
		row, ok := found[id]
		if !ok {
			row = WindowsObservation{ID: id, Status: "NOT_AVAILABLE", Value: json.RawMessage("[]")}
			status = "PARTIAL"
		}
		row.Source = "fixed-local-windows-provider/" + id
		rows = append(rows, row)
	}
	for _, id := range []string{"independent_measured_boot", "driver_signature_verification", "active_remote_session_attribution", "security_update_completeness"} {
		rows = append(rows, WindowsObservation{ID: id, Status: "UNKNOWN", Value: json.RawMessage("[]")})
	}
	return rows, status
}

func assessWindows(ctx context.Context, r map[string]any) {
	path := os.Getenv("SystemRoot") + `\System32\WindowsPowerShell\v1.0\powershell.exe`
	out := process.Run(ctx, path, []string{"-NoProfile", "-NonInteractive", "-Command", windowsProbe}, nil, 512<<10, 30*time.Second)
	rows, status := parseWindowsPosture(out)
	r["posture_schema"] = 1
	r["observed_at"] = time.Now().UTC()
	r["checks"] = rows
	r["observation_status"] = status
}
