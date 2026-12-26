package modules

import (
	"encoding/json"
	"testing"
)

func TestAndroidQFCoverageRejectsMissingAndContradictoryRows(t *testing.T) {
	valid := MVTResponse{AndroidQF: &AndroidQFSummary{Schema: 1, Files: []AndroidQFFileCoverage{
		{Path: "capture/packages.json", Artifact: "original-json", Module: "aqf_packages", Status: "VERIFIED", Records: 1},
		{Path: "unknown.bin", Artifact: "original-binary", Status: "UNVERIFIED"},
	}, VerifiedRecords: 1, UnverifiedFiles: 1}, Outputs: map[string]string{"aqf_packages.json": "[{}]"}}
	expected := map[string]string{"capture/packages.json": "original-json", "unknown.bin": "original-binary"}
	if err := validateAndroidQFSummary(valid, expected); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*MVTResponse){
		func(r *MVTResponse) { r.AndroidQF = nil },
		func(r *MVTResponse) { r.AndroidQF.Files = r.AndroidQF.Files[:1] },
		func(r *MVTResponse) { r.AndroidQF.Files[0].Artifact = "unrelated" },
		func(r *MVTResponse) { r.AndroidQF.Files[0].Module = ""; r.AndroidQF.Files[0].Status = "UNVERIFIED" },
		func(r *MVTResponse) { r.AndroidQF.Files[1].Records = 1 },
		func(r *MVTResponse) { r.AndroidQF.UnverifiedFiles = 0 },
		func(r *MVTResponse) { r.AndroidQF.VerifiedRecords = 0 },
		func(r *MVTResponse) { r.Outputs["aqf_packages.json"] = "[]" },
		func(r *MVTResponse) { r.Outputs["aqf_packages.json"] = "null" },
	} {
		data, _ := json.Marshal(valid)
		var changed MVTResponse
		if err := json.Unmarshal(data, &changed); err != nil {
			t.Fatal(err)
		}
		mutate(&changed)
		if validateAndroidQFSummary(changed, expected) == nil {
			t.Fatal("contradictory AQF coverage accepted")
		}
	}
}
