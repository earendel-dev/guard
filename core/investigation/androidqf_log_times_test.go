package investigation

import (
	"testing"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/modules"
)

func TestAndroidQFLogTimesKeepCoverageGaps(t *testing.T) {
	imported := acquisition.Import{Files: []acquisition.ImportedFile{
		{Path: "logs/match", Artifact: "qf.0000.bin", Modified: "2024-05-17T08:09:10.640123Z"},
		{Path: "logs/duplicate", Artifact: "qf.0001.bin", Modified: "2024-05-17T08:09:10Z"},
		{Path: "logs/unavailable", Artifact: "qf.0002.bin"},
		{Path: "logs/excluded", Artifact: "qf.0003.bin", Modified: "2024-05-17T08:09:10Z"},
	}}
	result := modules.MVTResponse{
		Inputs: map[string]string{"logs/match": "qf.0000.bin", "logs/duplicate": "qf.0001.bin", "logs/unavailable": "qf.0002.bin"},
		Outputs: map[string]string{"aqf_log_timestamps.json": `[
			{"path":"acquisition/logs/match","modified_time":"2024-05-17 08:09:10.640123"},
			{"path":"acquisition/logs/duplicate","modified_time":"2024-05-17 08:09:10.000000"},
			{"path":"acquisition/logs/duplicate","modified_time":"2024-05-17 08:09:10.000000"},
			{"path":"acquisition/logs/unavailable","modified_time":"1970-01-01 00:00:00.000000"},
			{"path":"acquisition/logs/excluded","modified_time":"2024-05-17 08:09:10.000000"}
		]`},
	}
	record, matched := compareAndroidQFLogTimes(imported, result, "engine-digest")
	if matched != 1 || record.EngineRows != 5 || record.Unexpected != 1 || record.Malformed || len(record.Rows) != 4 {
		t.Fatalf("unexpected timestamp accounting: %+v", record)
	}
	for i, want := range []string{"VERIFIED", "UNVERIFIED", "TIME_UNAVAILABLE", "NOT_SENT"} {
		if record.Rows[i].Status != want {
			t.Errorf("%s: got %s, want %s", record.Rows[i].Path, record.Rows[i].Status, want)
		}
	}
}
