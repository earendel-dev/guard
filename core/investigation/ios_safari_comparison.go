package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"slices"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

const iosSafariComparisonArtifact = "ios.safari.coverage.json"

var safariRecordModules = [...]struct{ module, database, result, locator string }{
	{"safari_history", "History.db", safariHistoryResult, "safari_history_db"},
	{"safari_browser_state", "BrowserState.db", safariStateResult, "safari_browser_state_db"},
}

type iosSafariSourceComparison struct {
	Artifact   string                `json:"artifact"`
	Source     iosWebSource          `json:"source"`
	Status     string                `json:"status"`
	OutputRows int                   `json:"output_rows"`
	Comparison *iosBrowserComparison `json:"comparison,omitempty"`
}

type iosSafariModuleComparison struct {
	Module      string                      `json:"module"`
	Output      string                      `json:"output"`
	OutputState string                      `json:"output_state"`
	Reported    int                         `json:"output_rows"`
	Unassigned  int                         `json:"rows_without_verified_database"`
	Sources     []iosSafariSourceComparison `json:"sources"`
}

type iosSafariComparison struct {
	Schema       int                         `json:"schema"`
	EngineSHA256 string                      `json:"engine_sha256"`
	LimitReached bool                        `json:"limit_reached,omitempty"`
	Modules      []iosSafariModuleComparison `json:"modules"`
}

type safariProfile struct{ domain, directory string }

// A discarded row could hide an alternative candidate. Require agreement for
// both complete source projections before treating a profile as eligible.
func verifiedSafariProfiles(comparison iosSafariComparison) map[safariProfile]bool {
	if comparison.LimitReached || len(comparison.Modules) != len(safariRecordModules) {
		return nil
	}
	type databases struct {
		seen   [2]int
		agrees [2]bool
	}
	counts := map[safariProfile]databases{}
	for i, module := range comparison.Modules {
		if module.Module != safariRecordModules[i].module || module.OutputState != "READ" || module.Unassigned != 0 {
			return nil
		}
		for _, source := range module.Sources {
			profile := safariProfile{source.Source.Domain, path.Dir(source.Source.ManifestPath)}
			entry := counts[profile]
			entry.seen[i]++
			entry.agrees[i] = source.Status == "AGREES"
			counts[profile] = entry
		}
	}
	verified := map[safariProfile]bool{}
	for profile, count := range counts {
		if count.seen == [2]int{1, 1} && count.agrees == [2]bool{true, true} {
			verified[profile] = true
		}
	}
	return verified
}

func reconcileIOSSafariOriginals(capture acquisition.Import, result modules.MVTResponse) iosSafariComparison {
	coverage := iosSafariComparison{Schema: 1, LimitReached: result.SafariOriginals != nil && result.SafariOriginals.LimitReached}
	sources := safariBackupSources(capture, result.Backup)
	locations := slices.Sorted(maps.Keys(sources))
	for _, spec := range safariRecordModules {
		module := iosSafariModuleComparison{Module: spec.module, Output: spec.result, OutputState: "UNAVAILABLE", Sources: []iosSafariSourceComparison{}}
		bySource := map[string][]json.RawMessage{}
		if raw, found := result.Outputs[spec.result]; found {
			var rows []json.RawMessage
			if json.Unmarshal([]byte(raw), &rows) != nil || rows == nil || len(rows) > safariRowLimit {
				module.OutputState = "INVALID"
			} else {
				module.OutputState, module.Reported = "READ", len(rows)
				for _, row := range rows {
					var fields map[string]json.RawMessage
					var location string
					if !evidenceJSONUnambiguous(row) || json.Unmarshal(row, &fields) != nil || json.Unmarshal(fields[spec.locator], &location) != nil ||
						path.Base(sources[location].source.ManifestPath) != spec.database {
						module.Unassigned++
						continue
					}
					bySource[location] = append(bySource[location], row)
				}
			}
		}
		for _, location := range locations {
			blob := sources[location]
			if path.Base(blob.source.ManifestPath) != spec.database {
				continue
			}
			original := iosBrowserOriginal(result, spec.module, blob.artifact)
			source := iosSafariSourceComparison{Artifact: blob.artifact, Source: blob.source, Status: "NOT_AVAILABLE", OutputRows: len(bySource[location])}
			if original.Artifact == blob.artifact && original.SHA256 == blob.source.SHA256 &&
				(result.Version == mvtBaseVersion || result.Version == mvtNovemberVersion || result.Version == mvtNextVersion) {
				source.Status = original.Status
				if original.Status == "READ" {
					source.Status = "OUTPUT_UNVERIFIED"
					if module.OutputState == "READ" || module.OutputState == "UNAVAILABLE" && len(original.Keys) > 0 {
						comparison := compareIOSBrowserRows(spec.module, original.Keys, bySource[location])
						source.Comparison = &comparison
						source.Status = "AGREES"
						if comparison.Missing+comparison.Unexpected+comparison.Invalid > 0 {
							source.Status = "DIFFERS"
						}
					}
				}
			}
			module.Sources = append(module.Sources, source)
		}
		coverage.Modules = append(coverage.Modules, module)
	}
	return coverage
}

func recordIOSSafariComparison(r *model.Report, v *vault.Vault, log *audit.Log, comparison iosSafariComparison, engineSHA256 string) error {
	comparison.EngineSHA256 = engineSHA256
	raw, err := json.Marshal(comparison)
	if err != nil {
		return err
	}
	if err = v.Put(iosSafariComparisonArtifact, raw); err != nil {
		return err
	}
	matched, counted, reported, databases, unassessed, unassigned := 0, 0, 0, 0, 0, 0
	differs := false
	for _, module := range comparison.Modules {
		databases += len(module.Sources)
		reported += module.Reported
		unassigned += module.Unassigned
		differs = differs || module.OutputState == "INVALID" || module.Unassigned > 0
		for _, source := range module.Sources {
			if source.Comparison == nil {
				unassessed++
			} else {
				matched += source.Comparison.Matched
				counted += source.Comparison.OriginalRows
			}
			differs = differs || source.Status == "DIFFERS"
		}
	}
	check := model.Check{ID: "ios-safari-original-coverage", Status: "PARTIAL", Tool: "guard-safari-originals/1",
		Artifact: iosSafariComparisonArtifact, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)),
		Reason: fmt.Sprintf("Matched %d of %d scoped original Safari records. MVT returned %d rows. Original comparison was unavailable for %d databases, and %d output rows could not be bound to a preserved database.", matched, counted, reported, unassessed, unassigned)}
	if databases > 0 && unassessed == 0 && unassigned == 0 {
		check.Comparison = &model.RecordComparison{OriginalCandidates: counted, EngineRows: reported, VerifiedRows: matched}
	}
	if databases == 0 && reported == 0 && !differs {
		check.Status, check.ReasonCode = "NOT_AVAILABLE", "NO_SOURCES"
		check.Reason = "The saved backup provided no supported Safari databases to compare."
	}
	if differs {
		check.Status = "INCONCLUSIVE"
	}
	if comparison.LimitReached {
		check.Status, check.ReasonCode = "INCONCLUSIVE", "SOURCE_LIMIT"
		check.Reason = "Safari source databases exceeded the comparison limit. The original databases and MVT output remain preserved."
	}
	r.Checks = append(r.Checks, check)
	return log.Append("analysis", check.ID, check.Status)
}
