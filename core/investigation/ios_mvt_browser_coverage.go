package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

const iosMVTBrowserCoverageArtifact = "ios.mvt.browser-coverage.json"

type iosMVTBrowserCoverage struct {
	Output           string                `json:"output"`
	Status           string                `json:"status"`
	Rows             *int                  `json:"rows,omitempty"`
	Artifact         string                `json:"artifact,omitempty"`
	SHA256           string                `json:"sha256,omitempty"`
	Path             string                `json:"source_path"`
	ComparisonStatus string                `json:"comparison_status,omitempty"`
	Comparison       *iosBrowserComparison `json:"comparison,omitempty"`
}

var iosMVTBrowserOutputs = []struct{ module, title string }{
	{"chrome_history", "Chrome history"},
	{"chrome_favicon", "Chrome favicons"},
	{"firefox_history", "Firefox history"},
	{"firefox_favicon", "Firefox favicons"},
}

func recordIOSMVTBrowserCoverage(r *model.Report, v *vault.Vault, log *audit.Log, capture acquisition.Import, result modules.MVTResponse, resultSHA256 string) error {
	check := model.Check{ID: "ios-mvt-browser-coverage", Status: "NOT_RUN", Tool: "guard-ios-mvt-coverage/2",
		Reason: "Chrome and Firefox history and favicon modules were not run for this backup."}
	if result.Executed {
		coverage := iosMVTBrowserRecords(capture, result)
		data, err := json.Marshal(struct {
			Schema       int                     `json:"schema"`
			EngineResult string                  `json:"engine_result"`
			EngineSHA256 string                  `json:"engine_sha256"`
			Coverage     []iosMVTBrowserCoverage `json:"coverage"`
		}{Schema: 2, EngineResult: "mvt.analysis.json", EngineSHA256: resultSHA256, Coverage: coverage})
		if err != nil {
			return err
		}
		if err := v.Put(iosMVTBrowserCoverageArtifact, data); err != nil {
			return err
		}
		summaries := make([]string, 0, len(coverage))
		check.Status = "PARTIAL"
		compared := 0
		totals := model.RecordComparison{}
		for i, row := range coverage {
			summaries = append(summaries, iosMVTBrowserOutputs[i].title+": "+row.summary())
			if row.Comparison != nil {
				compared++
				totals.OriginalCandidates += row.Comparison.OriginalRows
				totals.VerifiedRows += row.Comparison.Matched
				if row.Rows != nil {
					totals.EngineRows += *row.Rows
				}
			}
			if row.ComparisonStatus == "DIFFERS" {
				check.Status = "INCONCLUSIVE"
			}
		}
		if compared == len(coverage) {
			check.Comparison = &totals
		}
		check.Reason = strings.Join(summaries, ". ") + ". Coverage applies to the supported databases in this backup."
		check.Artifact = iosMVTBrowserCoverageArtifact
		check.ArtifactSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	r.Checks = append(r.Checks, check)
	return log.Append("analysis", check.ID, check.Status)
}

func iosMVTBrowserRecords(capture acquisition.Import, result modules.MVTResponse) []iosMVTBrowserCoverage {
	blobs := iosBackupBlobs(capture, result.Backup)
	coverage := make([]iosMVTBrowserCoverage, 0, len(iosMVTBrowserOutputs))
	for _, output := range iosMVTBrowserOutputs {
		source := iosMVTSourceModules[output.module]
		row := iosMVTBrowserCoverage{Output: output.module + ".json", Path: source.manifestPath}
		blob, preserved := source.preservedBlob(blobs)
		if preserved {
			row.Artifact, row.SHA256 = blob.artifact, blob.source.SHA256
		}
		raw, exists := result.Outputs[row.Output]
		switch {
		case !exists && !preserved:
			row.Status = "SOURCE_UNAVAILABLE"
		case !exists:
			row.Status = "NO_MODULE_OUTPUT"
		case !preserved:
			row.Status = "SOURCE_UNVERIFIED"
		default:
			row.Status, row.Rows = iosMVTBrowserOutputCount(raw)
		}
		if preserved {
			compareIOSBrowserOriginal(&row, output.module, raw, result)
		}
		coverage = append(coverage, row)
	}
	return coverage
}

func compareIOSBrowserOriginal(row *iosMVTBrowserCoverage, module, raw string, result modules.MVTResponse) {
	row.ComparisonStatus = "NOT_AVAILABLE"
	if result.Version != mvtBaseVersion && result.Version != mvtNovemberVersion && result.Version != mvtNextVersion {
		return
	}
	original, exists := result.BrowserOriginals[module]
	if !exists || original.Artifact != row.Artifact || original.SHA256 != row.SHA256 {
		return
	}
	row.ComparisonStatus = original.Status
	if original.Status != "READ" {
		return
	}
	row.ComparisonStatus = "OUTPUT_UNVERIFIED"
	if row.Status == "NO_MODULE_OUTPUT" && len(original.Keys) > 0 {
		row.Comparison = &iosBrowserComparison{OriginalRows: len(original.Keys), Missing: len(original.Keys)}
		row.ComparisonStatus = "DIFFERS"
		return
	}
	if row.Status != "EXTRACTED" {
		return
	}
	var records []json.RawMessage
	if json.Unmarshal([]byte(raw), &records) != nil || records == nil || len(records) > 10000 {
		return
	}
	comparison := compareIOSBrowserRows(module, original.Keys, records)
	row.Comparison = &comparison
	row.ComparisonStatus = "AGREES"
	if comparison.Missing+comparison.Unexpected+comparison.Invalid > 0 {
		row.ComparisonStatus = "DIFFERS"
	}
}

func iosMVTBrowserOutputCount(raw string) (string, *int) {
	var records []map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &records) != nil || records == nil {
		return "INVALID_OUTPUT", nil
	}
	for _, record := range records {
		if len(record) == 0 {
			return "INVALID_OUTPUT", nil
		}
	}
	rows := len(records)
	return "EXTRACTED", &rows
}

func (row iosMVTBrowserCoverage) summary() string {
	switch row.ComparisonStatus {
	case "AGREES", "DIFFERS":
		if row.Rows == nil {
			return fmt.Sprintf("no MVT output for %d original records", row.Comparison.OriginalRows)
		}
		return fmt.Sprintf("%d of %d original records matched %d output rows", row.Comparison.Matched, row.Comparison.OriginalRows, *row.Rows)
	case "SIDECAR_PRESENT":
		return "database has a journal sidecar; comparison unavailable"
	case "UNSUPPORTED_DATABASE":
		return "original database schema or row values are unsupported for comparison"
	case "COMPARISON_LIMIT":
		return "original database exceeded comparison limits"
	}
	switch row.Status {
	case "EXTRACTED":
		return fmt.Sprintf("%d output rows; original records were not independently compared", *row.Rows)
	case "SOURCE_UNAVAILABLE":
		return "supported source unavailable"
	case "NO_MODULE_OUTPUT":
		return "source preserved, no MVT output"
	case "INVALID_OUTPUT":
		return "MVT output has an unsupported shape"
	default:
		return "MVT output has no verified source"
	}
}
