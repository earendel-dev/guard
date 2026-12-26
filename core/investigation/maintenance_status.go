package investigation

import (
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"regexp"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
)

type MaintenanceSnapshot struct {
	Status    string             `json:"status"`
	CheckedAt *time.Time         `json:"checked_at,omitempty"`
	Results   []MaintenanceStage `json:"results,omitempty"`
}

type MaintenanceStage struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	ReleaseState string `json:"release_state,omitempty"`
	Latest       string `json:"latest,omitempty"`
}

var maintenanceStages = []struct{ key, release string }{
	{"adb_engine", "adb"}, {"clamav_engine", "clamav"}, {"clamav_data", ""},
	{"mvt_engine", "mvt"}, {"yara_engine", "yara"}, {"yara_x_engine", "yara-x"},
	{"apk_signature_runtime", "apk_cryptography"}, {"ioc_worker", ""}, {"ioc_data", ""}, {"yara_family_rules", ""},
	{"androidqf_engine", "androidqf"}, {"mobile_hashes", ""}, {"guard_application", ""}, {"mobile_catalog", ""},
}

var maintenanceVersion = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

var trackedRulePublishers = []string{"novispy_rules", "eset_rules", "reversinglabs_rules", "yara_forge_rules", "zimperium_rules", "talos_rules"}

// readMaintenanceSnapshot projects the scheduler's local receipt for display.
// It never affects current readiness or reads an endpoint or path from that receipt.
func readMaintenanceSnapshot(configPath string) *MaintenanceSnapshot {
	if !filepath.IsAbs(configPath) {
		return nil
	}
	file := filepath.Join(filepath.Dir(configPath), "engine-maintenance-last.json")
	data, err := integrity.ReadFileBounded(file, 256<<10)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var report map[string]json.RawMessage
	var checked time.Time
	if err != nil || json.Unmarshal(data, &report) != nil || json.Unmarshal(report["checked_at"], &checked) != nil || checked.IsZero() {
		return &MaintenanceSnapshot{Status: "UNAVAILABLE"}
	}
	var official map[string]struct {
		Latest string `json:"latest"`
		State  string `json:"version_status"`
		Status string `json:"status"`
	}
	_ = json.Unmarshal(report["official_release_checks"], &official)
	snapshot := &MaintenanceSnapshot{Status: "REPORTED", CheckedAt: &checked}
	for _, stage := range maintenanceStages {
		var raw struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(report[stage.key], &raw) != nil {
			continue
		}
		row := MaintenanceStage{ID: stage.key, Status: "UNKNOWN"}
		switch raw.Status {
		case "UP_TO_DATE", "UPDATED", "UPDATE_FAILED", "DEFERRED_DESKTOP_OPEN", "NOT_ENROLLED", "NO_REVIEWED_TRANSITION",
			"DISABLED_BY_SCHEDULE", "NO_APPROVED_REMOTE", "REVIEW_REQUIRED", "SOURCE_UNAVAILABLE":
			row.Status = raw.Status
		case "MAINTENANCE_IDENTITY_FAILED", "PROCESS_CHECK_FAILED":
			row.Status = "UPDATE_FAILED"
		}
		release := official[stage.release]
		if stage.release != "" && release.State == "REVIEW_REQUIRED" {
			row.ReleaseState = release.State
			if maintenanceVersion.MatchString(release.Latest) {
				row.Latest = release.Latest
			}
		} else if row.Status != "DEFERRED_DESKTOP_OPEN" && stage.release != "" && (release.State == "SOURCE_UNAVAILABLE" || release.State == "INSTALLED_VERSION_UNVERIFIED") {
			row.ReleaseState = release.State
		}
		snapshot.Results = append(snapshot.Results, row)
	}
	for _, id := range trackedRulePublishers {
		if release, exists := official[id]; exists {
			row := MaintenanceStage{ID: id, Status: "SOURCE_UNAVAILABLE"}
			if release.Status == "CHECKED" && maintenanceVersion.MatchString(release.Latest) {
				row.Status, row.Latest = "RULE_SOURCE_TRACKED", release.Latest
				if release.State == "REVIEW_REQUIRED" {
					row.ReleaseState = "REVIEW_REQUIRED"
				}
			}
			snapshot.Results = append(snapshot.Results, row)
		}
	}
	if len(snapshot.Results) == 0 {
		return &MaintenanceSnapshot{Status: "UNAVAILABLE"}
	}
	return snapshot
}
