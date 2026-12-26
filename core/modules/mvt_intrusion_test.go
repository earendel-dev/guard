package modules

import (
	"encoding/json"
	"testing"
)

func TestIntrusionCoverageRejectsContradictoryWorkerAccounting(t *testing.T) {
	valid := MVTResponse{Intrusion: &IntrusionLogsSummary{Schema: 1, Files: []IntrusionLogFile{{Path: "events.txt", Artifact: "original", Status: "PARSED", Lines: 2, Events: map[string]int{"dns_event": 2}}}, Events: 2, Duplicates: 1, UniqueEvents: map[string]int{"dns_event": 1}, TimestampSource: "SOURCE_UNIX_MS_NETWORK_NS_SECURITY_UTC"}, Outputs: map[string]string{"dns_event.json": "[{}]"}}
	expected := map[string]string{"events.txt": "original"}
	if err := ValidateIntrusionSummary(valid, expected); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*MVTResponse){
		func(r *MVTResponse) { r.Intrusion.Files = nil },
		func(r *MVTResponse) { r.Intrusion.Files[0].Artifact = "unrelated" },
		func(r *MVTResponse) { r.Intrusion.Files[0].Status = "UNPROCESSED" },
		func(r *MVTResponse) { r.Intrusion.Duplicates = 0 },
		func(r *MVTResponse) { r.Intrusion.UniqueEvents["unknown"] = 1 },
		func(r *MVTResponse) { r.Outputs["dns_event.json"] = "[]" },
		func(r *MVTResponse) { r.Outputs["dns_event.json"] = "null" },
	} {
		data, _ := json.Marshal(valid)
		var changed MVTResponse
		if err := json.Unmarshal(data, &changed); err != nil {
			t.Fatal(err)
		}
		mutate(&changed)
		if ValidateIntrusionSummary(changed, expected) == nil {
			t.Fatal("contradictory coverage accepted")
		}
	}
}

func TestIntrusionTimelineRejectsContradictoryReferences(t *testing.T) {
	timeline := &IntrusionNetworkTimeline{WindowMS: 120000, DNSUsable: 1, Matched: 1, Links: []IntrusionNetworkLink{{
		Package: "org.example", Hostname: "example.invalid", IP: "192.0.2.1",
		DNS: IntrusionLogRef{Artifact: "dns", TimeMS: 1000, Line: 1}, Connection: IntrusionLogRef{Artifact: "connection", TimeMS: 2000, Line: 1},
	}}}
	valid := MVTResponse{Intrusion: &IntrusionLogsSummary{
		Schema: 2, Events: 2, UniqueEvents: map[string]int{"dns_event": 1, "connect_event": 1},
		TimestampSource: "SOURCE_UNIX_MS_NETWORK_NS_SECURITY_UTC", NetworkTimeline: timeline,
		Files: []IntrusionLogFile{
			{Path: "dns.txt", Artifact: "dns", Status: "PARSED", Lines: 1, Events: map[string]int{"dns_event": 1}},
			{Path: "connect.txt", Artifact: "connection", Status: "PARSED", Lines: 1, Events: map[string]int{"connect_event": 1}},
		},
	}, Outputs: map[string]string{"dns_event.json": "[{}]", "connect_event.json": "[{}]"}}
	expected := map[string]string{"dns.txt": "dns", "connect.txt": "connection"}
	if err := ValidateIntrusionSummary(valid, expected); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*IntrusionLogsSummary){
		"missing coverage":                   func(s *IntrusionLogsSummary) { s.NetworkTimeline = nil },
		"historical shape with added claims": func(s *IntrusionLogsSummary) { s.Schema = 1 },
		"wrong source type":                  func(s *IntrusionLogsSummary) { s.NetworkTimeline.Links[0].DNS.Artifact = "connection" },
		"wrong source line":                  func(s *IntrusionLogsSummary) { s.NetworkTimeline.Links[0].DNS.Line = 2 },
		"simultaneous entries":               func(s *IntrusionLogsSummary) { s.NetworkTimeline.Links[0].DNS.TimeMS = 2000 },
		"counted twice":                      func(s *IntrusionLogsSummary) { s.NetworkTimeline.ConnectionAmbiguous = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			data, _ := json.Marshal(valid)
			var changed MVTResponse
			if err := json.Unmarshal(data, &changed); err != nil {
				t.Fatal(err)
			}
			mutate(changed.Intrusion)
			if ValidateIntrusionSummary(changed, expected) == nil {
				t.Fatal("contradictory timeline accepted")
			}
		})
	}
}
