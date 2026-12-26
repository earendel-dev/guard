package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

func TestMVTDNSReviewRequiresTheOriginalEventBeforeExcluding(t *testing.T) {
	for _, tc := range []struct {
		name, original string
		shouldExclude  bool
	}{
		{"matching", `{"dns_event":{"hostname":"watch.example.invalid","event_time":1746979200000,"ip_addresses":[]}}`, true},
		{"different event", `{"dns_event":{"hostname":"watch.example.invalid","event_time":1746979200001,"ip_addresses":[]}}`, false},
		{"altered extra field", `{"dns_event":{"hostname":"watch.example.invalid","event_time":1746979200000,"ip_addresses":[],"extra":1}}`, false},
		{"original engine field", `{"dns_event":{"hostname":"watch.example.invalid","event_time":1746979200000,"ip_addresses":[],"timestamp":"claimed"}}`, false},
		{"ambiguous field", `{"dns_event":{"hostname":"watch.example","hostname":"watch.example.invalid","event_time":1746979200000,"ip_addresses":[]}}`, false},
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
			orig := []byte("\r\n\r" + tc.original + "\n")
			capture := acquisition.Import{Complete: true, Format: acquisition.FormatIntrusionLogs}
			for i, name := range []string{"z.TXT", "a.txt"} {
				artifact := fmt.Sprintf("qf.%04d.bin", i)
				if err = v.Put(artifact, orig); err != nil {
					t.Fatal(err)
				}
				capture.Files = append(capture.Files, acquisition.ImportedFile{
					Artifact: artifact, Path: name, SHA256: fmt.Sprintf("%x", sha256.Sum256(orig)),
					Size: int64(len(orig)), Status: "PRESERVED",
				})
			}
			result := modules.MVTResponse{
				Executed: true, Mode: "INTRUSION_LOGS_IMPORT", Version: mvtBaseVersion,
				Findings: []model.Finding{{ID: "mvt-1", Detail: "lookalike", Artifact: "intrusion.import.json"}},
				Outputs:  map[string]string{"alerts.json": `[{"module":"dns_event","message":"lookalike","matched_indicator":{"type":"domains","value":"watch.example"},"event":{"event_time":1746979200000,"timestamp":"MVT generated","hostname":"watch.example.invalid","ip_addresses":[]}}]`},
			}
			findings, _, err := reviewMVTIntrusionFindings(t.Context(), &model.Report{}, v, log, capture, result, "verified-fixture-digest")
			if err != nil {
				t.Fatal(err)
			}
			raw, err := v.ReadVerified(mvtDNSReviewArtifact)
			var review struct {
				Mismatches  []mvtDNSObservation
				Unconfirmed []mvtDNSObservation
			}
			if err != nil || json.Unmarshal(raw, &review) != nil {
				t.Fatal("missing signed review evidence", err)
			}
			if !tc.shouldExclude {
				if len(findings) != 1 || len(review.Mismatches) != 0 || len(review.Unconfirmed) != 1 {
					t.Fatalf("unconfirmed alert disappeared: %s", raw)
				}
				return
			}
			if len(findings) != 0 || len(review.Mismatches) != 1 || len(review.Unconfirmed) != 0 {
				t.Fatalf("exact original failed to authenticate the exclusion: %s", raw)
			}
			source := review.Mismatches[0].Original
			if source == nil || source.Line != 3 || source.Path != "a.txt" || source.Copies != 2 ||
				source.SHA256 != capture.Files[1].SHA256 || source.Artifact != capture.Files[1].Artifact {
				t.Fatalf("incorrect original reference: %+v", source)
			}
		})
	}
}

func TestMVTDNSResultIndexRequiresUniqueRows(t *testing.T) {
	const event = `{"event_time":1746979200000,"hostname":"watch.example","ip_addresses":[]}`
	const duplicate = `{"event_time":1746979200000,"hostname":"watch.example","ip_addresses":[],"timestamp":"generated"}`
	digest, valid := mvtIntrusionEventDigest(json.RawMessage(event), "dns_event", true)
	if !valid || indexMVTIntrusionRows("["+event+"]", "dns_event").rows[digest] != 1 {
		t.Fatal("the individual DNS result row could not be attributed")
	}
	if indexMVTIntrusionRows("["+event+","+duplicate+"]", "dns_event").rows[digest] != 0 {
		t.Fatal("a duplicate shared result was treated as a unique citation")
	}
}
