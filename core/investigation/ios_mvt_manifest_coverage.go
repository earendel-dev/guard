package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

const iosMVTManifestCoverageArtifact = "ios.mvt.manifest-coverage.json"

type iosMVTManifestRow struct {
	FileID       string          `json:"file_id"`
	Domain       *string         `json:"domain"`
	RelativePath *string         `json:"relative_path"`
	Flags        *int            `json:"flags"`
	Missing      json.RawMessage `json:"missing"`
}

func (r iosMVTManifestRow) complete() bool {
	return r.FileID != "" && r.Domain != nil && r.RelativePath != nil && r.Flags != nil &&
		(len(r.Missing) == 0 || string(r.Missing) == "true" || string(r.Missing) == "false")
}

func (r iosMVTManifestRow) agrees(expected modules.IOSBackupRecord) bool {
	return r.complete() && r.FileID == expected.FileID && *r.Domain == expected.Domain &&
		*r.RelativePath == expected.RelativePath && *r.Flags == expected.Flags &&
		(string(r.Missing) == "true") == (expected.Status == "MISSING")
}

type iosMVTManifestCoverage struct {
	SensitiveRecords []modules.IOSBackupRecord `json:"profile_and_managed_records,omitempty"`
	Schema           int                       `json:"schema"`
	Status           string                    `json:"status"`
	Manifest         string                    `json:"manifest"`
	PayloadSHA256    string                    `json:"manifest_payload_sha256,omitempty"`
	ManifestSHA256   string                    `json:"manifest_sha256"`
	EngineResult     string                    `json:"engine_result"`
	EngineSHA256     string                    `json:"engine_result_sha256"`
	Expected         int                       `json:"expected"`
	Reported         *int                      `json:"reported,omitempty"`
	Agreed           int                       `json:"agreed"`
	Omitted          int                       `json:"omitted"`
	Different        int                       `json:"different"`
	Unexpected       int                       `json:"unexpected"`
	DuplicateIDs     int                       `json:"duplicate_ids"`
}

func recordIOSMVTManifestCoverage(r *model.Report, v *vault.Vault, log *audit.Log, capture acquisition.Import, result modules.MVTResponse, resultDigest string) error {
	check := model.Check{ID: "ios-mvt-manifest-coverage", Status: "NOT_RUN", Tool: "guard-ios-mvt-manifest/1",
		Reason: "MVT did not analyze the backup manifest."}
	if result.Executed {
		source, expected := iosMVTManifestSource(capture, result.Backup)
		check.Status, check.Reason = "NOT_AVAILABLE", "A verified backup manifest source was unavailable for comparison with MVT's output."
		if expected != nil {
			coverage := compareIOSMVTManifest(expected, result.Outputs)
			coverage.SensitiveRecords = iosManagedRecords(expected)
			coverage.Schema, coverage.Manifest, coverage.ManifestSHA256 = 1, source.artifact, source.source.SHA256
			if source.source.ReceiptSHA256 != "" {
				coverage.ManifestSHA256, coverage.PayloadSHA256 = source.source.ReceiptSHA256, source.source.SHA256
			}
			coverage.EngineResult, coverage.EngineSHA256 = "mvt.analysis.json", resultDigest
			raw, err := json.Marshal(coverage)
			if err != nil {
				return err
			}
			if err = v.Put(iosMVTManifestCoverageArtifact, raw); err != nil {
				return err
			}
			check.Artifact, check.ArtifactSHA256 = iosMVTManifestCoverageArtifact, fmt.Sprintf("%x", sha256.Sum256(raw))
			if len(coverage.SensitiveRecords) > 0 {
				managed := iosManagedCheck(coverage.SensitiveRecords, check)
				r.Checks = append(r.Checks, managed)
				if err := log.Append("analysis", managed.ID, managed.Status); err != nil {
					return err
				}
			}
			switch coverage.Status {
			case "AGREES":
				check.Status = "COMPLETED"
				check.Reason = fmt.Sprintf("The identity and stored-file status of all %d manifest rows agree with the records extracted by MVT.", coverage.Expected)
			case "DIFFERS":
				check.Status = "INCONCLUSIVE"
				check.Reason = fmt.Sprintf("MVT agreed with %d of %d manifest rows. %d were omitted, %d differed, %d unexpected identities were reported, and %d identities were repeated.", coverage.Agreed, coverage.Expected, coverage.Omitted, coverage.Different, coverage.Unexpected, coverage.DuplicateIDs)
			case "OUTPUT_INVALID":
				check.Status, check.Reason = "INCONCLUSIVE", "MVT produced a manifest output with an unsupported or incomplete row format."
			case "OUTPUT_MISSING":
				check.Reason = "MVT did not produce a manifest row list. Its manifest parser coverage is unavailable."
			}
		}
	}
	r.Checks = append(r.Checks, check)
	return log.Append("analysis", check.ID, check.Status)
}

func compareIOSMVTManifest(expected map[string]modules.IOSBackupRecord, outputs map[string]string) iosMVTManifestCoverage {
	coverage := iosMVTManifestCoverage{Status: "OUTPUT_MISSING", Expected: len(expected)}
	raw, exists := outputs["manifest.json"]
	if !exists {
		return coverage
	}
	coverage.Status = "OUTPUT_INVALID"
	var rows []iosMVTManifestRow
	if !evidenceJSONUnambiguous([]byte(raw)) || json.Unmarshal([]byte(raw), &rows) != nil || rows == nil || len(rows) > modules.MaxIOSManifestRecords {
		return coverage
	}
	actual := make(map[string]iosMVTManifestRow, len(rows))
	duplicates := map[string]bool{}
	for _, row := range rows {
		if !row.complete() {
			return coverage
		}
		if _, repeated := actual[row.FileID]; repeated {
			duplicates[row.FileID] = true
		}
		actual[row.FileID] = row
	}
	reported := len(rows)
	coverage.Reported, coverage.DuplicateIDs = &reported, len(duplicates)
	for id, row := range expected {
		observed, present := actual[id]
		switch {
		case !present:
			coverage.Omitted++
		case duplicates[id]:
			// Ambiguous identities never count as agreement.
		case !observed.agrees(row):
			coverage.Different++
		default:
			coverage.Agreed++
		}
	}
	for id := range actual {
		if _, known := expected[id]; !known {
			coverage.Unexpected++
		}
	}
	coverage.Status = "DIFFERS"
	if coverage.Expected == coverage.Agreed && coverage.Unexpected == 0 {
		coverage.Status = "AGREES"
	}
	return coverage
}

// Keep only regular manifest entries. Neither a filename nor a backup
// establishes a currently installed profile or device management.
func iosManagedRecords(rows map[string]modules.IOSBackupRecord) []modules.IOSBackupRecord {
	var selected []modules.IOSBackupRecord
	for _, row := range rows {
		if row.Flags != 1 {
			continue
		}
		name := strings.ToLower(row.RelativePath)
		if strings.HasSuffix(name, ".mobileconfig") || strings.HasPrefix(name, "library/configurationprofiles/") || strings.HasPrefix(name, "library/managed preferences/") {
			selected = append(selected, row)
		}
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].FileID < selected[j].FileID })
	return selected
}

func iosManagedCheck(records []modules.IOSBackupRecord, source model.Check) model.Check {
	missing := 0
	for _, row := range records {
		if row.Status != "PRESENT" {
			missing++
		}
	}
	return model.Check{ID: "ios-profile-traces", Tool: "guard-ios-manifest/1", Artifact: source.Artifact, ArtifactSHA256: source.ArtifactSHA256, Status: "PARTIAL", ReasonCode: "PROFILE_NAMES_ONLY", Reason: fmt.Sprintf("Backup manifest lists %d configuration profile or managed preference paths, including %d missing payloads. Only filenames and availability were reviewed. Installation, current management and malicious use are unverified.", len(records), missing)}
}
