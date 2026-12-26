package host

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/process"
)

func TestWindowsPostureRetainsPrefixAndMarksUnfinishedChecks(t *testing.T) {
	out := process.Result{Output: []byte("{\"id\":\"secure_boot\",\"status\":\"OBSERVED\",\"value\":[false]}\n{\"id\":"), Err: errors.New("deadline"), Truncated: true}
	rows, status := parseWindowsPosture(out)
	if status != "PARTIAL" || len(rows) != 18 || rows[0].Status != "OBSERVED" || string(rows[0].Value) != "[false]" || rows[1].Status != "NOT_AVAILABLE" || rows[17].Status != "UNKNOWN" {
		t.Fatal(rows, status)
	}
}

func TestWindowsPostureRejectsContradictionsAndUnsafeStructures(t *testing.T) {
	for _, line := range []string{
		`{"id":"injected","status":"OBSERVED","value":[]}`,
		`{"id":"tpm","status":"PASSED","value":[]}`,
		`{"id":"tpm","status":"OBSERVED","value":null}`,
		`{"id":"tpm","status":"OBSERVED","value":{},"command":"execute"}`,
		`{"id":"tpm","status":"OBSERVED","value":[]} trailing`,
	} {
		rows, status := parseWindowsPosture(process.Result{Output: []byte(line)})
		if status != "PARTIAL" || rows[1].Status != "NOT_AVAILABLE" {
			t.Fatal(line, rows)
		}
	}
	duplicate := []byte("{\"id\":\"tpm\",\"status\":\"OBSERVED\",\"value\":[]}\n{\"id\":\"tpm\",\"status\":\"OBSERVED\",\"value\":[]}")
	rows, _ := parseWindowsPosture(process.Result{Output: duplicate})
	if rows[1].Status != "INVALID" {
		t.Fatal("duplicate observation silently replaced", rows)
	}
}

func TestWindowsPostureCompleteInventoryAndLiteralHostileText(t *testing.T) {
	var output strings.Builder
	for _, id := range windowsIDs {
		raw, _ := json.Marshal(WindowsObservation{ID: id, Status: "OBSERVED", Value: json.RawMessage(`["<script>inert</script>"]`)})
		output.Write(raw)
		output.WriteByte('\n')
	}
	rows, status := parseWindowsPosture(process.Result{Output: []byte(output.String())})
	if status != "OBSERVED" || len(rows) != 18 || !strings.Contains(string(rows[0].Value), "script") {
		t.Fatal(rows, status)
	}
	for _, row := range rows {
		if row.Status == "TRUSTED" || row.Status == "PASSED" {
			t.Fatal("observation became trust assertion")
		}
	}
}
