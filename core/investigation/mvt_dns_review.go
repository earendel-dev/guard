package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

const mvtDNSReviewArtifact = "mvt.dns.review.json"

type mvtAlert struct {
	Module, Message string
	Event           json.RawMessage
	Indicator       struct{ Type, Value string } `json:"matched_indicator"`
}

type mvtDNSObservation struct {
	AlertRow  int                   `json:"alert_row"`
	FindingID string                `json:"finding_id"`
	Host      string                `json:"dns_hostname"`
	Indicator string                `json:"indicator_domain"`
	Original  *mvtIntrusionOriginal `json:"original,omitempty"`
}

// Review the reported hostname and require the corresponding original record
// before excluding a mismatch. Raw MVT alerts remain available.
func recordMVTDNSReview(r *model.Report, v *vault.Vault, log *audit.Log, findings []model.Finding, alerts []mvtAlert, originals map[int]mvtIntrusionOriginal, refs map[string]mvtFindingSource, sourceSHA256 string) ([]model.Finding, error) {
	observations := identifyMVTDNSObservations(findings, alerts)
	if len(observations) == 0 {
		return findings, nil
	}
	mismatches := []mvtDNSObservation{}
	var unconfirmed []mvtDNSObservation
	excluded := make(map[string]bool, len(originals))
	linked := make(map[string]mvtIntrusionOriginal, len(originals))
	for _, observation := range observations {
		source, found := originals[observation.AlertRow]
		if matchesMVTDomain(observation.Host, observation.Indicator) {
			if _, linkedToRow := refs[observation.FindingID]; linkedToRow {
				linked[observation.FindingID] = source
			}
		} else if found {
			observation.Original = &source
			mismatches = append(mismatches, observation)
			excluded[observation.FindingID] = true
		} else {
			unconfirmed = append(unconfirmed, observation)
		}
	}
	retained := make([]model.Finding, 0, len(findings)-len(excluded))
	for _, finding := range findings {
		if !excluded[finding.ID] {
			retained = append(retained, finding)
		}
	}
	record := struct {
		Schema       int                             `json:"schema"`
		Source       string                          `json:"source"`
		SourceSHA256 string                          `json:"source_sha256"`
		Reviewed     int                             `json:"reviewed"`
		Mismatches   []mvtDNSObservation             `json:"mismatches"`
		Unconfirmed  []mvtDNSObservation             `json:"unconfirmed,omitempty"`
		Linked       map[string]mvtIntrusionOriginal `json:"linked_findings,omitempty"`
	}{3, "mvt.analysis.json", sourceSHA256, len(observations), mismatches, unconfirmed, linked}
	raw, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	if err = v.Put(mvtDNSReviewArtifact, raw); err != nil {
		return nil, err
	}
	check := model.Check{ID: "mvt-dns-domain-review", Status: "PARTIAL", Tool: "guard-mvt-dns/1",
		Artifact: mvtDNSReviewArtifact, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)),
		Reason: fmt.Sprintf("Guard compared %d DNS alerts with their reported hostnames. %d findings cite an original log line and a unique MVT row. Original log records verified %d exclusions. %d unverified mismatches remain findings. The encrypted case keeps every original MVT alert.", len(observations), len(linked), len(mismatches), len(unconfirmed))}
	r.Checks = append(r.Checks, check)
	return retained, log.Append("analysis", check.ID, check.Status)
}

func identifyMVTDNSObservations(findings []model.Finding, alerts []mvtAlert) []mvtDNSObservation {
	var observations []mvtDNSObservation
	for i, alert := range alerts {
		if alert.Module != "dns_event" || alert.Indicator.Type != "domains" {
			continue
		}
		host, domain := mvtDNSHost(alert.Event), normalizeMVTDomain(alert.Indicator.Value)
		if host == "" || domain == "" {
			continue
		}
		observations = append(observations, mvtDNSObservation{
			AlertRow: i + 1, FindingID: findings[i].ID, Host: host, Indicator: domain,
		})
	}
	return observations
}

func matchesMVTDomain(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func mvtDNSHost(raw json.RawMessage) string {
	var event struct {
		Hostname string
		IPs      []string `json:"ip_addresses"`
	}
	if json.Unmarshal(raw, &event) != nil {
		return ""
	}
	for _, address := range event.IPs {
		// MVT can also test the address array. A non-IP value makes the
		// candidate field ambiguous, so retain the original observation.
		if _, err := netip.ParseAddr(strings.TrimLeft(address, "/")); err != nil {
			return ""
		}
	}
	return normalizeMVTDomain(event.Hostname)
}

func normalizeMVTDomain(value string) string {
	value = strings.TrimSuffix(value, ".")
	if len(value) > 253 || !strings.Contains(value, ".") {
		return ""
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return ""
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range label {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	return strings.ToLower(value)
}
