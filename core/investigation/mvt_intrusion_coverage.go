package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

const mvtIntrusionCoverageArtifact = "mvt.intrusion.coverage.json"

type mvtIntrusionModuleCoverage struct {
	ResultFile          string `json:"result_file"`
	Originals           int    `json:"unique_verifiable_originals"`
	IdenticalCopies     int    `json:"additional_identical_originals"`
	UnverifiedOriginals int    `json:"unverifiable_original_events"`
	Reported            int    `json:"engine_rows"`
	Verified            int    `json:"verified_rows"`
	Missing             int    `json:"originals_without_matching_row"`
	Unmatched           int    `json:"engine_identities_without_verifiable_original"`
	Repeated            int    `json:"additional_identical_engine_rows"`
	Invalid             int    `json:"unverifiable_engine_rows"`
	InvalidSet          bool   `json:"invalid_result_file,omitempty"`
}

func compareMVTIntrusionModule(kind string, originals mvtIntrusionOriginals, output mvtIntrusionOutput) mvtIntrusionModuleCoverage {
	events := originals.events[kind]
	row := mvtIntrusionModuleCoverage{ResultFile: kind + ".json", Originals: len(events),
		UnverifiedOriginals: originals.unverified[kind], Reported: output.reported,
		Repeated: output.repeated, Invalid: output.invalid, InvalidSet: output.invalidSet}
	for digest, original := range events {
		row.IdenticalCopies += original.Copies - 1
		resultRow, exists := output.rows[digest]
		if !exists {
			row.Missing++
		} else if resultRow > 0 {
			row.Verified++
		}
	}
	for digest := range output.rows {
		if _, found := events[digest]; !found {
			row.Unmatched++
		}
	}
	return row
}

func recordMVTIntrusionCoverage(r *model.Report, v *vault.Vault, log *audit.Log, originals mvtIntrusionOriginals, engine map[string]mvtIntrusionOutput, resultSHA256 string) error {
	const inventory = "intrusion.import.json"
	var inventorySHA256 string
	for _, entry := range v.Entries {
		if entry.Name == inventory {
			inventorySHA256 = entry.SHA256
			break
		}
	}
	if inventorySHA256 == "" {
		return errors.New("intrusion coverage has no preserved input inventory")
	}
	coverage := struct {
		Schema          int                          `json:"schema"`
		ImportInventory string                       `json:"import_inventory"`
		ImportSHA256    string                       `json:"import_sha256"`
		EngineResult    string                       `json:"engine_result"`
		EngineSHA256    string                       `json:"engine_sha256"`
		UnreadableLines int                          `json:"unverifiable_source_lines"`
		LimitReached    bool                         `json:"source_event_limit_reached,omitempty"`
		Modules         []mvtIntrusionModuleCoverage `json:"modules"`
	}{Schema: 1, ImportInventory: inventory, ImportSHA256: inventorySHA256,
		EngineResult: "mvt.analysis.json", EngineSHA256: resultSHA256,
		UnreadableLines: originals.unreadableLines, LimitReached: originals.limitReached}
	verified, expected, reported := 0, 0, 0
	agrees := originals.unreadableLines == 0 && !originals.limitReached
	for _, kind := range mvtIntrusionKinds {
		row := compareMVTIntrusionModule(kind, originals, engine[kind])
		coverage.Modules = append(coverage.Modules, row)
		verified += row.Verified
		expected += row.Originals + row.UnverifiedOriginals
		reported += row.Reported
		agrees = agrees && row.Verified == row.Originals && row.Verified == row.Reported &&
			row.UnverifiedOriginals == 0 && !row.InvalidSet
	}
	raw, err := json.Marshal(coverage)
	if err != nil {
		return err
	}
	if err = v.Put(mvtIntrusionCoverageArtifact, raw); err != nil {
		return err
	}
	check := model.Check{ID: "mvt-intrusion-event-coverage", Status: "INCONCLUSIVE", Tool: "guard-intrusion-coverage/1",
		Artifact: mvtIntrusionCoverageArtifact, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)),
		Comparison: &model.RecordComparison{OriginalCandidates: expected, EngineRows: reported, VerifiedRows: verified, UnverifiableSourceLines: coverage.UnreadableLines},
		Reason:     fmt.Sprintf("%d events in the original DNS, connection and security logs matched one MVT output row each. %d source candidates and %d engine rows were counted. %d source lines could not be checked. The case retains the coverage differences.", verified, expected, reported, coverage.UnreadableLines)}
	if agrees && verified > 0 {
		check.Status = "COMPLETED"
		check.Reason = fmt.Sprintf("All %d distinct DNS, connection and security events in the supported original logs match one MVT output row each.", verified)
	}
	if coverage.LimitReached {
		check.ReasonCode, check.Comparison = "SOURCE_LIMIT", nil
		check.Reason = "The original log comparison reached its event limit. The case retains the originals and MVT output."
	}
	r.Checks = append(r.Checks, check)
	return log.Append("analysis", check.ID, check.Status)
}
