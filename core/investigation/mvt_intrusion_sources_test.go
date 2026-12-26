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

func TestMVTIntrusionConnectionCitationRequiresExactSourceAndUniqueRow(t *testing.T) {
	const event = `{"event_time":1746979201000,"ip_address":"192.0.2.34","port":443,"package_name":"org.example"}`
	engineEvent := strings.TrimSuffix(event, "}") + `,"timestamp":"MVT generated","matched_ip":"192.0.2.34"}`
	for _, tc := range []struct {
		name, kind, original, rows string
		linked                     bool
	}{
		{"exact", "connect_event", event, "[" + engineEvent + "]", true},
		{"other-kind", "dns_event", event, "[" + engineEvent + "]", false},
		{"other-port", "connect_event", strings.Replace(event, "443", "8443", 1), "[" + engineEvent + "]", false},
		{"reserved-field-in-original", "connect_event", engineEvent, "[" + engineEvent + "]", false},
		{"duplicate-engine-row", "connect_event", event, "[" + event + "," + engineEvent + "]", false},
		{"missing-engine-row", "connect_event", event, "[]", false},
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
			original := []byte("\r\n" + `{"` + tc.kind + `":` + tc.original + "}\n")
			if err := v.Put("source.bin", original); err != nil {
				t.Fatal(err)
			}
			capture := acquisition.Import{Complete: true, Format: acquisition.FormatIntrusionLogs, Files: []acquisition.ImportedFile{{
				Artifact: "source.bin", Path: "log.TXT", SHA256: fmt.Sprintf("%x", sha256.Sum256(original)), Size: int64(len(original)), Status: "PRESERVED",
			}}}
			result := modules.MVTResponse{
				Executed: true, Mode: "INTRUSION_LOGS_IMPORT", Version: mvtBaseVersion,
				Findings: []model.Finding{{ID: "mvt-1", Detail: "fixture match", Artifact: "intrusion.import.json"}},
				Outputs: map[string]string{
					"connect_event.json": tc.rows,
					"alerts.json":        `[{"module":"connect_event","message":"fixture match","event":` + engineEvent + `}]`,
				},
			}
			findings, refs, err := reviewMVTIntrusionFindings(t.Context(), &model.Report{}, v, log, capture, result, "result-digest")
			if err != nil || len(findings) != 1 || findings[0].Artifact != "intrusion.import.json" || (len(refs) == 1) != tc.linked {
				t.Fatalf("wrong citation scope: %+v %+v (%v)", findings, refs, err)
			}
			raw, err := v.ReadVerified(mvtIntrusionSourcesArtifact)
			var provenance struct {
				Scoped    int                             `json:"scoped_observations"`
				Citations map[string]mvtIntrusionCitation `json:"source_by_finding"`
			}
			if err != nil || json.Unmarshal(raw, &provenance) != nil || provenance.Scoped != 1 || len(provenance.Citations) != len(refs) {
				t.Fatalf("missing source evidence accounting: %s (%v)", raw, err)
			}
			if tc.linked {
				ref := refs["mvt-1"]
				if ref.Artifact != "source.bin" || ref.Output.SourcePath != "log.TXT" || ref.Output.SourceLine != 2 ||
					ref.Output.AlertRow != 1 || ref.Output.ResultRow != 1 || ref.Output.ResultFile != "connect_event.json" ||
					provenance.Citations["mvt-1"].Copies != 1 {
					t.Fatalf("wrong connection citation: %+v", ref)
				}
			}
		})
	}
}
