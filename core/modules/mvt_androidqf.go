package modules

import (
	"encoding/json"
	"errors"
	"path"
	"strings"
)

// AndroidQFMaxRecords matches the reviewed MVT worker's per-source parser envelope.
const AndroidQFMaxRecords = 10000

type AndroidQFFileCoverage struct {
	Path             string `json:"path"`
	Artifact         string `json:"artifact"`
	Module           string `json:"module"`
	Status           string `json:"status"`
	Records          int    `json:"records"`
	UnsupportedLines int    `json:"unsupported_lines"`
}

type AndroidQFSummary struct {
	Schema          int                     `json:"schema"`
	Files           []AndroidQFFileCoverage `json:"files"`
	VerifiedRecords int                     `json:"verified_records"`
	UnverifiedFiles int                     `json:"unverified_files"`
}

func validateAndroidQFSummary(response MVTResponse, expected map[string]string) error {
	summary := response.AndroidQF
	if summary == nil || summary.Schema != 1 || len(summary.Files) != len(expected) || summary.VerifiedRecords <= 0 || summary.UnverifiedFiles < 0 {
		return errors.New("missing AndroidQF parser coverage")
	}
	seen, modules := map[string]bool{}, map[string]int{}
	selected := map[string]bool{}
	verified, unverified := 0, 0
	processBasename := "ps.txt"
	if response.Version == "2026.11.30" || response.Version == MVTReviewedVersion {
		for name := range expected {
			if path.Base(name) == "processes.txt" {
				processBasename = "processes.txt"
				break
			}
		}
	}
	for _, file := range summary.Files {
		if expected[file.Path] == "" || expected[file.Path] != file.Artifact || seen[file.Path] || file.Records < 0 || file.Records > AndroidQFMaxRecords || file.UnsupportedLines < 0 {
			return errors.New("invalid AndroidQF input accounting")
		}
		seen[file.Path] = true
		base := path.Base(file.Path)
		expectedModule := map[string]string{
			"packages.json": "aqf_packages", "getprop.txt": "aqf_get_prop", processBasename: "aqf_processes",
			"files.json": "aqf_files", "mounts.json": "mounts", "root_binaries.json": "root_binaries",
		}[base]
		if strings.HasPrefix(base, "settings_") && strings.HasSuffix(base, ".txt") {
			expectedModule = "aqf_settings"
		}
		if file.Module != expectedModule || expectedModule != "" && selected[base] {
			return errors.New("omitted or ambiguous AndroidQF parser assignment")
		}
		selected[base] = true
		if file.Module == "" {
			if file.Status != "UNVERIFIED" || file.Records != 0 || file.UnsupportedLines != 0 {
				return errors.New("unverified AndroidQF input claimed parsed")
			}
			unverified++
			continue
		}
		state := "VERIFIED"
		if file.UnsupportedLines > 0 {
			state = "PARTIAL"
		} else if file.Records == 0 {
			state = "EMPTY"
		}
		if file.Status != state {
			return errors.New("invalid AndroidQF parser assignment or state")
		}
		modules[file.Module] += file.Records
		verified += file.Records
	}
	if verified != summary.VerifiedRecords || unverified != summary.UnverifiedFiles {
		return errors.New("contradictory AndroidQF summary")
	}
	for module, count := range modules {
		data := response.Outputs[module+".json"]
		if data == "" && count == 0 {
			continue
		}
		var rows []json.RawMessage
		if json.Unmarshal([]byte(data), &rows) != nil || rows == nil || len(rows) != count {
			return errors.New("AndroidQF output record count mismatch")
		}
	}
	return nil
}
