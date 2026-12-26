package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

const iosMVTDomainReviewArtifact = "ios.mvt.domain-review.json"

type iosMVTDomainMismatch struct {
	FindingID   string           `json:"finding_id"`
	Hosts       []string         `json:"hostnames"`
	Indicator   string           `json:"indicator_domain"`
	Source      mvtFindingSource `json:"source"`
	OriginalKey string           `json:"original_row_sha256,omitempty"`
}

type iosMVTDomainReview struct {
	Schema       int                    `json:"schema"`
	Source       string                 `json:"source"`
	SourceSHA256 string                 `json:"source_sha256"`
	Reviewed     int                    `json:"reviewed"`
	Mismatches   []iosMVTDomainMismatch `json:"mismatches"`
	Unconfirmed  []iosMVTDomainMismatch `json:"unconfirmed,omitempty"`
}

func recordIOSMVTDomainReview(r *model.Report, v *vault.Vault, log *audit.Log, result modules.MVTResponse, refs map[string]mvtFindingSource, resultDigest string) ([]model.Finding, error) {
	findings, review := reviewIOSMVTBrowserDomains(result, refs)
	if review.Reviewed == 0 {
		return findings, nil
	}
	review.Schema, review.Source, review.SourceSHA256 = 2, "mvt.analysis.json", resultDigest
	raw, err := json.Marshal(review)
	if err != nil {
		return nil, err
	}
	if err = v.Put(iosMVTDomainReviewArtifact, raw); err != nil {
		return nil, err
	}
	check := model.Check{ID: "ios-mvt-domain-review", Status: "PARTIAL", Tool: "guard-ios-mvt-domain/2",
		Artifact: iosMVTDomainReviewArtifact, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)),
		Reason: fmt.Sprintf("Guard checked the hostnames in %d browser alerts linked to preserved sources. %d domain mismatches were excluded. %d mismatches remain findings because the original row could not be verified. The case retains every original MVT alert.", review.Reviewed, len(review.Mismatches), len(review.Unconfirmed))}
	r.Checks = append(r.Checks, check)
	return findings, log.Append("analysis", check.ID, check.Status)
}

func reviewIOSMVTBrowserDomains(result modules.MVTResponse, refs map[string]mvtFindingSource) ([]model.Finding, iosMVTDomainReview) {
	review := iosMVTDomainReview{Mismatches: []iosMVTDomainMismatch{}}
	if !result.Executed || (result.Mode != "IOS_BACKUP_IMPORT" && result.Mode != "IOS_FILESYSTEM_IMPORT") || len(refs) == 0 {
		return result.Findings, review
	}
	// Changes to a module's URL fields need review before excluding its alerts.
	if result.Version != mvtBaseVersion && result.Version != mvtNovemberVersion && result.Version != mvtNextVersion {
		return result.Findings, review
	}
	var alerts []json.RawMessage
	if json.Unmarshal([]byte(result.Outputs["alerts.json"]), &alerts) != nil || len(alerts) != len(result.Findings) {
		return result.Findings, review
	}
	findings := make([]model.Finding, 0, len(result.Findings))
	for i, finding := range result.Findings {
		var alert mvtAlert
		if !evidenceJSONUnambiguous(alerts[i]) || json.Unmarshal(alerts[i], &alert) != nil {
			findings = append(findings, finding)
			continue
		}
		ref, linked := refs[finding.ID]
		if linked && ref.Output.AlertRow == i+1 && ref.Output.ResultRow > 0 && ref.Output.ResultFile == alert.Module+".json" && alert.Indicator.Type == "domains" {
			hosts := iosMVTBrowserHosts(alert)
			domain := normalizeMVTDomain(alert.Indicator.Value)
			if len(hosts) > 0 && domain != "" {
				review.Reviewed++
				if !slices.ContainsFunc(hosts, func(host string) bool { return matchesMVTDomain(host, domain) }) {
					mismatch := iosMVTDomainMismatch{FindingID: finding.ID, Hosts: hosts, Indicator: domain, Source: ref}
					mismatch.OriginalKey = corroboratedIOSBrowserKey(alert, ref, iosBrowserOriginal(result, alert.Module, ref.Artifact))
					if mismatch.OriginalKey == "" {
						review.Unconfirmed = append(review.Unconfirmed, mismatch)
						findings = append(findings, finding)
						continue
					}
					review.Mismatches = append(review.Mismatches, mismatch)
					continue
				}
			}
		}
		findings = append(findings, finding)
	}
	return findings, review
}

func iosBrowserOriginal(result modules.MVTResponse, module, artifact string) modules.IOSBrowserOriginal {
	if module == "safari_history" || module == "safari_browser_state" {
		if result.SafariOriginals != nil && !result.SafariOriginals.LimitReached {
			return result.SafariOriginals.Sources[module][artifact]
		}
		return modules.IOSBrowserOriginal{}
	}
	return result.BrowserOriginals[module]
}

func corroboratedIOSBrowserKey(alert mvtAlert, ref mvtFindingSource, original modules.IOSBrowserOriginal) string {
	if original.Status != "READ" || original.Artifact != ref.Artifact || original.SHA256 != ref.SHA256 || ref.SHA256 == "" {
		return ""
	}
	if key, valid := iosBrowserProjectionDigest(alert.Module, alert.Event); valid && slices.Contains(original.Keys, key) {
		return key
	}
	return ""
}

func iosMVTBrowserHosts(alert mvtAlert) []string {
	var event struct {
		URL         string `json:"url"`
		TabURL      string `json:"tab_url"`
		IconURL     string `json:"icon_url"`
		HistoryURL  string `json:"history_url"`
		SessionData []struct {
			URL string `json:"entry_url"`
		} `json:"session_data"`
	}
	if json.Unmarshal(alert.Event, &event) != nil {
		return nil
	}
	var addresses []string
	switch alert.Module {
	case "safari_history", "chrome_history", "firefox_history":
		addresses = []string{event.URL}
	case "chrome_favicon":
		addresses = []string{event.URL, event.IconURL}
	case "firefox_favicon":
		addresses = []string{event.URL, event.HistoryURL}
	case "safari_browser_state":
		addresses = []string{event.TabURL}
		for _, entry := range event.SessionData {
			addresses = append(addresses, entry.URL)
		}
	default:
		return nil
	}
	var hosts []string
	for _, address := range addresses {
		if address == "" {
			continue
		}
		host := normalizeMVTDomain(safariHTTPHost(address))
		if host == "" {
			// An unparseable candidate may be what the engine matched.
			return nil
		}
		hosts = append(hosts, host)
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}
