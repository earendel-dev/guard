package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

func TestIntrusionTimelineAuthenticatesSelectedEvidence(t *testing.T) {
	for _, variant := range []string{"historical", "fresh", "wrong-source-digest", "changed-file", "changed-case", "analysis-disagrees",
		"original-hostname", "original-ip", "original-time", "original-package", "original-line", "ambiguous-original"} {
		t.Run(variant, func(t *testing.T) {
			v, key, report := intrusionTimelineCase(t, variant)
			service := New(Config{KeyRoot: t.TempDir()})
			if variant == "fresh" {
				service = New(Config{KeyRoot: filepath.Dir(key)})
				service.latest, service.casePath = &report, v.Root
			} else if _, err := service.OpenSavedCase(t.Context(), v.Root, key); err != nil {
				t.Fatal(err)
			}
			caseID := v.ID
			if variant == "changed-case" {
				caseID = "other-case"
			}
			if variant == "changed-file" {
				if err := os.WriteFile(filepath.Join(v.Root, "dns.sealed"), []byte("changed"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			view, err := service.IntrusionTimeline(t.Context(), caseID)
			if variant != "historical" && variant != "fresh" {
				if err == nil || view != nil {
					t.Fatalf("contradictory timeline returned a view: %+v", view)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if view.CaseID != v.ID || view.SHA256 != report.Checks[0].ArtifactSHA256 || len(view.Sources) != 2 ||
				view.Sources["dns"].Path != "dir/dns.txt" || len(view.Timeline.Links) != 1 || view.Timeline.Links[0].Connection.Line != 1 {
				t.Fatalf("wrong verified timeline: %+v", view)
			}
		})
	}
}

func intrusionTimelineCase(t *testing.T, variant string) (*vault.Vault, string, model.Report) {
	t.Helper()
	auditCase, _ := logCase(t, false)
	auditBytes, err := auditCase.ReadVerified("audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	keys := filepath.Join(root, "owner-keys")
	v, err := vault.New(filepath.Join(root, "cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string, data []byte) string {
		t.Helper()
		if err := v.Put(name, data); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(data))
	}
	encode := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	put("audit.jsonl", auditBytes)
	inputs, hashes := map[string]string{}, map[string]string{}
	capture := acquisition.Import{Format: acquisition.FormatIntrusionLogs, Complete: true}
	var files []modules.IntrusionLogFile
	dns := `{"dns_event":{"event_time":1000,"hostname":"fixture.invalid","ip_addresses":["/192.0.2.3","192.0.2.4"],"package_name":"org.example"}}`
	connection := `{"connect_event":{"event_time":2000,"ip_address":"192.0.2.3","package_name":"org.example"}}`
	switch variant {
	case "original-hostname":
		dns = strings.Replace(dns, "fixture.invalid", "other.invalid", 1)
	case "original-ip":
		connection = strings.Replace(connection, "192.0.2.3", "192.0.2.4", 1)
	case "original-time":
		dns = strings.Replace(dns, "1000", "1001", 1)
	case "original-package":
		connection = strings.Replace(connection, "org.example", "org.other", 1)
	case "original-line":
		dns = dns + "\r\n\r\n"
	case "ambiguous-original":
		connection = strings.Replace(connection, `"package_name"`, `"PACKAGE_NAME":"org.other","package_name"`, 1)
	}
	if variant != "original-line" {
		dns = "\r\n\r" + dns
	}
	for _, row := range []struct {
		file, kind, raw string
		lines           int
	}{{"dns", "dns_event", dns, 3}, {"connection", "connect_event", connection, 1}} {
		path := "dir/" + row.file + ".txt"
		digest := put(row.file, []byte(row.raw))
		inputs[path], hashes[row.file] = row.file, digest
		capture.Files = append(capture.Files, acquisition.ImportedFile{Artifact: row.file, Path: path, SHA256: digest, Size: int64(len(row.raw)), Status: "PRESERVED"})
		files = append(files, modules.IntrusionLogFile{Path: path, Artifact: row.file, Status: "PARSED", Lines: row.lines, BlankLines: row.lines - 1, Events: map[string]int{row.kind: 1}})
	}
	put("intrusion.import.json", encode(capture))
	timeline := &modules.IntrusionNetworkTimeline{WindowMS: 120000, DNSUsable: 1, Matched: 1, Links: []modules.IntrusionNetworkLink{{
		Package: "org.example", Hostname: "fixture.invalid", IP: "192.0.2.3", DNS: modules.IntrusionLogRef{Artifact: "dns", Line: 3, TimeMS: 1000},
		Connection: modules.IntrusionLogRef{Artifact: "connection", Line: 1, TimeMS: 2000},
	}}}
	analysis := modules.MVTResponse{Schema: 1, Mode: "INTRUSION_LOGS_IMPORT", Executed: true, Inputs: inputs,
		Intrusion: &modules.IntrusionLogsSummary{Schema: 2, Events: 2, UniqueEvents: map[string]int{"dns_event": 1, "connect_event": 1},
			TimestampSource: "SOURCE_UNIX_MS_NETWORK_NS_SECURITY_UTC", Files: files, NetworkTimeline: timeline},
		Outputs: map[string]string{"dns_event.json": "[{}]", "connect_event.json": "[{}]"}}
	put("mvt.analysis.json", encode(analysis))
	if variant == "wrong-source-digest" {
		hashes["dns"] = hashes["connection"]
	} else if variant == "analysis-disagrees" {
		timeline.Links[0].Hostname = "other.invalid"
	}
	digest := put(intrusionTimelineArtifact, encode(intrusionTimelineRecord{Schema: 1, SourceHash: hashes, Timeline: timeline}))
	report := model.Report{Schema: 1, CaseID: v.ID, Device: map[string]string{}, Host: map[string]any{}, Findings: []model.Finding{},
		Checks: []model.Check{{ID: intrusionTimelineCheck, Status: "PARTIAL", Artifact: intrusionTimelineArtifact, ArtifactSHA256: digest}}}
	put("report.json", encode(report))
	if _, err = v.Finalize(); err != nil {
		t.Fatal(err)
	}
	return v, filepath.Join(keys, v.ID+".key"), report
}

func TestPreserveIntrusionTimelineKeepsConflictingEngineOutput(t *testing.T) {
	root := t.TempDir()
	v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.New(filepath.Join(root, "timeline-audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	for _, artifact := range []string{"dns", "connection", "mvt.analysis.json"} {
		if err := v.Put(artifact, []byte(`{"test":"preserved"}`)); err != nil {
			t.Fatal(err)
		}
	}
	timeline := &modules.IntrusionNetworkTimeline{Links: []modules.IntrusionNetworkLink{{
		Package: "org.example", Hostname: "fixture.invalid", IP: "192.0.2.3",
		DNS:        modules.IntrusionLogRef{Artifact: "dns", Line: 1, TimeMS: 1000},
		Connection: modules.IntrusionLogRef{Artifact: "connection", Line: 1, TimeMS: 2000},
	}}}
	report := &model.Report{}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(`{"test":"preserved"}`)))
	if err := preserveIntrusionTimeline(t.Context(), report, v, log, acquisition.Import{}, timeline, digest); err != nil {
		t.Fatal(err)
	}
	if len(report.Checks) != 1 || report.Checks[0].Status != "INCONCLUSIVE" || report.Checks[0].Artifact != "mvt.analysis.json" || report.Checks[0].ArtifactSHA256 != digest {
		t.Fatalf("expected inconclusive timeline with engine evidence: %+v", report.Checks)
	}
	for _, entry := range v.Entries {
		if entry.Name == intrusionTimelineArtifact {
			t.Fatal("the contradictory timeline was saved as verified evidence")
		}
	}
}
