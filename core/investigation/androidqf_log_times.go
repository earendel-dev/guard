package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

const androidQFLogTimesArtifact = "androidqf.log-timestamps.json"

type androidQFLogTimeRow struct {
	Path     string `json:"path"`
	Artifact string `json:"artifact"`
	SHA256   string `json:"sha256"`
	Source   string `json:"source_time"`
	MVTTime  string `json:"mvt_time,omitempty"`
	Status   string `json:"status"`
}

type androidQFLogTimes struct {
	Schema     int                   `json:"schema"`
	TimeBasis  string                `json:"time_basis"`
	MVTSHA256  string                `json:"mvt_analysis_sha256"`
	Rows       []androidQFLogTimeRow `json:"rows"`
	EngineRows int                   `json:"mvt_rows"`
	Unexpected int                   `json:"unexpected_mvt_rows"`
	Malformed  bool                  `json:"malformed_mvt_output"`
}

func compareAndroidQFLogTimes(imported acquisition.Import, result modules.MVTResponse, mvtSHA256 string) (androidQFLogTimes, int) {
	record := androidQFLogTimes{Schema: 1, TimeBasis: "FOLDER_UTC", MVTSHA256: mvtSHA256}
	if imported.Container != nil {
		record.TimeBasis = "ZIP_LOCAL_TIME_WITHOUT_OFFSET"
	}
	var rows []struct {
		Path     string `json:"path"`
		Modified string `json:"modified_time"`
	}
	if raw, exists := result.Outputs["aqf_log_timestamps.json"]; exists {
		record.Malformed = json.Unmarshal([]byte(raw), &rows) != nil || rows == nil
	}
	record.EngineRows = len(rows)
	outputs := make(map[string][]string, len(rows))
	for _, row := range rows {
		outputs[row.Path] = append(outputs[row.Path], row.Modified)
	}
	matched := 0
	for _, file := range imported.Files {
		if !acquisition.AndroidQFLogPath(file.Path) {
			continue
		}
		source := file.Modified
		if imported.Container != nil {
			source = file.ZIPLogTime
		}
		row := androidQFLogTimeRow{Path: file.Path, Artifact: file.Artifact, SHA256: file.SHA256, Source: source, Status: "NOT_SENT"}
		if result.Inputs[file.Path] == file.Artifact {
			key := "acquisition/" + file.Path
			values := outputs[key]
			delete(outputs, key)
			stamp := file.AndroidQFLogTime()
			row.Status = "UNVERIFIED"
			if len(values) == 1 {
				row.MVTTime = values[0]
			}
			if stamp.IsZero() {
				row.Status = "TIME_UNAVAILABLE"
			} else if !record.Malformed && len(values) == 1 && row.MVTTime == mvtLogTime(stamp) {
				row.Status = "VERIFIED"
				matched++
			}
		}
		record.Rows = append(record.Rows, row)
	}
	for _, values := range outputs {
		record.Unexpected += len(values)
	}
	return record, matched
}

func mvtLogTime(stamp time.Time) string {
	// The folder module obtains a floating-point st_mtime and Python rounds
	// it to microseconds when building the datetime.
	epoch := float64(stamp.Unix()) + float64(stamp.Nanosecond())/1e9
	whole, fraction := math.Modf(epoch)
	nanos := int64(math.RoundToEven(fraction*1e6)) * 1000
	return time.Unix(int64(whole), nanos).UTC().Format("2006-01-02 15:04:05.000000")
}

func recordAndroidQFLogTimes(r *model.Report, v *vault.Vault, log *audit.Log, imported acquisition.Import, result modules.MVTResponse, mvtSHA256 string) error {
	record, matched := compareAndroidQFLogTimes(imported, result, mvtSHA256)
	if len(record.Rows) == 0 && record.Unexpected == 0 && !record.Malformed {
		return nil
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err = v.Put(androidQFLogTimesArtifact, data); err != nil {
		return err
	}
	status := "PARTIAL"
	if matched == len(record.Rows) && record.Unexpected == 0 && !record.Malformed {
		status = "COMPLETED"
	}
	r.Checks = append(r.Checks, model.Check{ID: "androidqf-log-timestamps", Tool: "guard-androidqf", Status: status,
		Reason:   fmt.Sprintf("%d of %d saved log file modification times matched the MVT output. These times describe file metadata.", matched, len(record.Rows)),
		Artifact: androidQFLogTimesArtifact, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(data)),
		Comparison: &model.RecordComparison{OriginalCandidates: len(record.Rows), EngineRows: record.EngineRows, VerifiedRows: matched}})
	return log.Append("analysis", "androidqf-log-timestamps", status)
}
