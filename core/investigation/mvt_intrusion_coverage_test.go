package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

func TestMVTIntrusionCoverageChecksEvenWithoutFindings(t *testing.T) {
	const event = `{"event_time":1746979201000,"ip_address":"192.0.2.34","port":443,"package_name":"org.example"}`
	const source = `{"connect_event":` + event + "}\r\n"
	for _, tc := range []struct {
		name, output, status                            string
		verified, missing, unmatched, repeated, invalid int
	}{
		{"same event", "[" + event + "]", "COMPLETED", 1, 0, 0, 0, 0},
		{"equal count with replaced event", "[" + strings.Replace(event, "443", "8443", 1) + "]", "INCONCLUSIVE", 0, 1, 1, 0, 0},
		{"duplicate output", "[" + event + "," + event + "]", "INCONCLUSIVE", 0, 0, 0, 1, 0},
		{"malformed output row", "[{}]", "INCONCLUSIVE", 0, 1, 0, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
			if err != nil {
				t.Fatal(err)
			}
			log, err := v.NewAuditLog()
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			capture := acquisition.Import{Format: acquisition.FormatIntrusionLogs, Complete: true, Files: []acquisition.ImportedFile{{
				Artifact: "events.bin", Path: "events.txt", Status: "PRESERVED", Size: int64(len(source)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(source))),
			}}}
			inventory, err := json.Marshal(capture)
			if err != nil {
				t.Fatal(err)
			}
			for name, data := range map[string][]byte{"intrusion.import.json": inventory, "events.bin": []byte(source)} {
				if err := v.Put(name, data); err != nil {
					t.Fatal(err)
				}
			}
			result := modules.MVTResponse{Version: mvtBaseVersion, Executed: true, Mode: "INTRUSION_LOGS_IMPORT",
				Intrusion: &modules.IntrusionLogsSummary{}, Outputs: map[string]string{"connect_event.json": tc.output}}
			report := &model.Report{}
			findings, _, err := reviewMVTIntrusionFindings(t.Context(), report, v, log, capture, result, "engine-digest")
			if err != nil || len(findings) != 0 || len(report.Checks) != 1 || report.Checks[0].Status != tc.status {
				t.Fatalf("wrong coverage status or invented finding: %+v %+v (%v)", report.Checks, findings, err)
			}
			comparison := report.Checks[0].Comparison
			if comparison == nil || comparison.VerifiedRows != tc.verified || comparison.OriginalCandidates != 1 ||
				comparison.EngineRows != 1+tc.repeated || comparison.UnverifiableSourceLines != 0 {
				t.Fatalf("incorrect totals in the report: %+v", comparison)
			}
			raw, err := v.ReadVerified(mvtIntrusionCoverageArtifact)
			var coverage struct{ Modules []mvtIntrusionModuleCoverage }
			if err != nil || json.Unmarshal(raw, &coverage) != nil || len(coverage.Modules) != 3 {
				t.Fatalf("missing event coverage: %s (%v)", raw, err)
			}
			row := coverage.Modules[1]
			if row.ResultFile != "connect_event.json" || row.Originals != 1 || row.Verified != tc.verified ||
				row.Missing != tc.missing || row.Unmatched != tc.unmatched || row.Repeated != tc.repeated || row.Invalid != tc.invalid {
				t.Fatalf("incorrect reconciliation: %+v", row)
			}
		})
	}
}
