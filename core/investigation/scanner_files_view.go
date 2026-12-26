package investigation

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/vault"
)

type ScannerFileView struct {
	Artifact   string `json:"artifact"`
	Path       string `json:"path,omitempty"`
	SHA256     string `json:"sha256"`
	Status     string `json:"status"`
	Reason     string `json:"reason,omitempty"`
	ReasonCode string `json:"reason_code,omitempty"`
}

type ScannerFilesView struct {
	CaseID string            `json:"case_id"`
	SHA256 string            `json:"sha256"`
	Files  []ScannerFileView `json:"files"`
}

// Only per-file scanner indexes may be opened through this report action.
func scannerFilesArtifact(checkID, artifact string) bool {
	for _, engine := range []string{"yara", "yara-x", "clamav"} {
		if checkID == "retry-"+engine {
			return artifact == "retry."+engine+".inventory.json"
		}
		if checkID == "apk-large-"+engine || checkID == "import-large-"+engine || checkID == "disk-image-bytes-"+engine {
			return artifact == "native.large."+engine+".inventory.json"
		}
		if checkID == "disk-image-files-"+engine {
			return artifact == "disk-image-files."+engine+".json"
		}
		if checkID == "disk-image-files-large-"+engine {
			return artifact == "disk-files.large."+engine+".inventory.json"
		}
		if checkID == engine {
			if artifact == "native."+engine+".inventory.json" {
				return true
			}
			for _, format := range []string{"androidqf", "bugreport", "intrusion", "ios", "ios-filesystem", "samsung"} {
				if artifact == format+"."+engine+".json" {
					return true
				}
			}
		}
		for _, format := range []string{"androidqf", "samsung", "disk-image-files"} {
			if checkID == format+"-dex-"+engine {
				return artifact == "native."+checkID+".inventory.json"
			}
		}
	}
	return false
}

func (s *Service) ScannerFiles(parent context.Context, caseID, checkID, artifact string) (*ScannerFilesView, error) {
	if !scannerFilesArtifact(checkID, artifact) {
		return nil, errors.New("scanner file inventory is unavailable")
	}
	var view *ScannerFilesView
	err := s.inspectCaseArtifact(parent, caseID, "OPENING_SCANNER_FILES", checkID, artifact,
		func(ctx context.Context, opened *vault.Vault, digest string) error {
			files, err := readScannerFiles(ctx, opened, artifact, digest)
			if err == nil {
				view = &ScannerFilesView{CaseID: opened.ID, SHA256: digest, Files: files}
			}
			return err
		})
	if err != nil {
		return nil, err
	}
	return view, nil
}

func readScannerFiles(ctx context.Context, opened *vault.Vault, artifact, digest string) ([]ScannerFileView, error) {
	entries := make(map[string]string, len(opened.Entries))
	for _, entry := range opened.Entries {
		entries[entry.Name] = entry.SHA256
	}
	if len(digest) != 64 || entries[artifact] != digest {
		return nil, errors.New("scanner inventory SHA-256 does not match the signed report")
	}
	raw, err := opened.ReadVerified(artifact)
	if err != nil {
		return nil, err
	}
	var rows []importedScan
	inputs := entries
	paths := scannerOriginalPaths(opened, entries)
	if strings.HasPrefix(artifact, "retry.") {
		kind := strings.TrimSuffix(strings.TrimPrefix(artifact, "retry."), ".inventory.json")
		b, e := opened.ReadVerified(scanCheckpoint)
		var cp scanPlanRecord
		if e != nil || json.Unmarshal(b, &cp) != nil || cp.Schema != 1 || len(cp.Parent) != 64 || cp.Source == "" || !scannerFilesArtifact("retry-"+kind, artifact) {
			return nil, errors.New("invalid signed retry input index")
		}
		inputs = map[string]string{}
		for _, name := range cp.Targets[kind] {
			inputs[name] = cp.Digests[name]
		}
		paths = cp.Paths
	}
	if err := json.Unmarshal(raw, &rows); err != nil || len(rows) > len(inputs) || strings.HasPrefix(artifact, "retry.") && len(rows) != len(inputs) {
		return nil, errors.New("invalid signed scanner file inventory")
	}
	files := make([]ScannerFileView, 0, len(rows))
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if seen[row.Artifact] || len(row.ArtifactSHA256) != 64 || inputs[row.Artifact] != row.ArtifactSHA256 ||
			row.Result != "" && (len(row.ResultSHA256) != 64 || entries[row.Result] != row.ResultSHA256) {
			return nil, errors.New("scanner result does not identify the signed input and output")
		}
		switch row.Status {
		case "COMPLETED", "PARTIAL", "NOT_RUN", "FAILED", "BLOCKED", "NOT_AVAILABLE":
		default:
			return nil, errors.New("unknown scanner file status")
		}
		seen[row.Artifact] = true
		hash := row.ArtifactSHA256
		if row.PayloadSHA256 != "" {
			if len(row.PayloadSHA256) != 64 {
				return nil, errors.New("invalid original payload hash in scanner inventory")
			}
			hash = row.PayloadSHA256
		}
		files = append(files, ScannerFileView{Artifact: row.Artifact, Path: paths[row.Artifact], SHA256: hash,
			Status: row.Status, Reason: row.Reason, ReasonCode: row.ReasonCode})
	}
	return files, nil
}

func scannerOriginalPaths(opened *vault.Vault, entries map[string]string) map[string]string {
	paths := map[string]string{}
	base := "apk.inventory.json"
	if _, exists := entries[base]; exists {
		if capture, err := readAPKCapture(opened, base); err == nil {
			for _, file := range capture.Files {
				paths[file.Artifact] = file.Source
			}
			for _, file := range capture.Files {
				if parent := paths[file.Parent]; parent != "" && file.Member != "" {
					paths[file.Artifact] = parent + " / " + file.Member
				}
			}
		}
	}
	for _, name := range []string{"androidqf.import.json", "bugreport.import.json", "intrusion.import.json", "ios.import.json", "ios-filesystem.import.json", "samsung.import.json", "disk-image.files.json"} {
		if _, exists := entries[name]; !exists {
			continue
		}
		data, err := opened.ReadVerified(name)
		var imported acquisition.Import
		if err == nil && json.Unmarshal(data, &imported) == nil {
			for _, row := range imported.Files {
				if row.ArchivePath != "" {
					paths[row.Artifact] = row.ArchivePath
				} else {
					paths[row.Artifact] = row.Path
				}
			}
		}
	}
	for _, name := range []string{"androidqf.dex.json", "samsung.dex.json", "disk-image-files.dex.json"} {
		if _, exists := entries[name]; !exists {
			continue
		}
		data, err := opened.ReadVerified(name)
		var derived struct {
			APKs []importedAPKDEX `json:"apks"`
		}
		if err == nil && json.Unmarshal(data, &derived) == nil {
			for _, apk := range derived.APKs {
				for _, dex := range apk.DEX {
					if parent := paths[apk.APK]; parent != "" {
						paths[dex.Artifact] = parent + " / " + dex.Member
					}
				}
			}
		}
	}
	return paths
}
