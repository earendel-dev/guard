package investigation

import (
	"encoding/json"
	"testing"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
)

func TestMVTDNSReviewRequiresAnUnambiguousDomainMismatch(t *testing.T) {
	for _, tc := range []struct {
		name, module, host, indicator string
		addresses                     []string
		reviewed, excluded            int
	}{
		{"exact", "dns_event", "Watch.Example.", "watch.example", nil, 1, 0},
		{"subdomain", "dns_event", "a.watch.example", "watch.example", nil, 1, 0},
		{"label-prefix", "dns_event", "notwatch.example", "watch.example", nil, 1, 1},
		{"extra-suffix", "dns_event", "watch.example.invalid", "watch.example", []string{"/192.0.2.1"}, 1, 1},
		{"ambiguous-address", "dns_event", "other.example", "watch.example", []string{"watch.example"}, 0, 0},
		{"malformed-host", "dns_event", "watch.example/extra", "watch.example", nil, 0, 0},
		{"ip-indicator", "dns_event", "other.example", "192.0.2.1", []string{"192.0.2.1"}, 0, 0},
		{"other-module", "connect_event", "other.example", "watch.example", nil, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const detail = "fixture alert"
			alerts, err := json.Marshal([]map[string]any{{
				"module": tc.module, "message": detail,
				"event":             map[string]any{"hostname": tc.host, "ip_addresses": tc.addresses},
				"matched_indicator": map[string]string{"type": "domains", "value": tc.indicator},
			}})
			if err != nil {
				t.Fatal(err)
			}
			result := modules.MVTResponse{Executed: true, Mode: "INTRUSION_LOGS_IMPORT",
				Outputs:  map[string]string{"alerts.json": string(alerts)},
				Findings: []model.Finding{{ID: "mvt-1", Artifact: "intrusion.import.json", Detail: detail}},
			}
			observations := identifyMVTDNSObservations(result.Findings, mappedMVTIntrusionAlerts(result))
			mismatches := 0
			for _, observation := range observations {
				if !matchesMVTDomain(observation.Host, observation.Indicator) {
					mismatches++
				}
			}
			if len(observations) != tc.reviewed || mismatches != tc.excluded {
				t.Fatal(observations)
			}
			result.Findings[0].ID = "unlinked"
			if observations := identifyMVTDNSObservations(result.Findings, mappedMVTIntrusionAlerts(result)); len(observations) != 0 {
				t.Fatal("an unlinked observation was altered")
			}
		})
	}
}
