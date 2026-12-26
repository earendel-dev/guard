package modules

import (
	"encoding/hex"
	"errors"
	"path"
	"strings"
)

const iosBackupMetadataMode = "IOS_BACKUP_METADATA"

// MaxIOSManifestRecords bounds the full backup manifest, including directory rows.
const MaxIOSManifestRecords = 32768

// ValidateIOSBackupSummary rejects missing and contradictory original-file coverage.
func ValidateIOSBackupSummary(response MVTResponse, allowed map[string]bool) error {
	backup := response.Backup
	invalid := errors.New("invalid or contradictory iOS backup coverage")
	if backup == nil || backup.Schema != 1 || backup.MissingFiles < 0 || len(backup.SnapshotState) > 128 || len(backup.ManifestRecords) > MaxIOSManifestRecords || backup.ControlArtifacts["Info.plist"] == "" || backup.ControlArtifacts["Manifest.plist"] == "" {
		return invalid
	}
	if backup.DecryptionReceipt != "" && !backup.Encrypted {
		return invalid
	}
	metadataOnly := response.Mode == iosBackupMetadataMode
	if metadataOnly && (response.Executed || len(response.Outputs) != 0 || len(response.Findings) != 0) {
		return invalid
	}
	if backup.Encrypted && backup.DecryptionReceipt == "" {
		if response.Executed || backup.ManifestAssessed || len(response.Findings) != 0 || len(backup.ManifestRecords) != 0 || backup.MissingFiles != 0 || backup.Status != "ENCRYPTED_NOT_ANALYZED" {
			return invalid
		}
	} else if !(response.Executed || metadataOnly) || !backup.ManifestAssessed || backup.Status != "PARTIAL" || backup.ControlArtifacts["Manifest.db"] == "" {
		return invalid
	}
	seen := map[string]bool{}
	add := func(artifact string) bool {
		if artifact == "ios.import.json" || !allowed[artifact] || seen[artifact] {
			return false
		}
		seen[artifact] = true
		return true
	}
	for name, artifact := range backup.ControlArtifacts {
		if name != "Info.plist" && name != "Manifest.plist" && name != "Manifest.db" && name != "Status.plist" || !add(artifact) {
			return invalid
		}
	}
	if backup.DecryptionReceipt != "" && !add(backup.DecryptionReceipt) {
		return invalid
	}
	for name, value := range backup.Device {
		if name != "Product Type" && name != "Product Version" && name != "Build Version" && name != "Device Name" || len(value) > 256 {
			return invalid
		}
	}
	ids := map[string]bool{}
	missing := 0
	for _, row := range backup.ManifestRecords {
		id, err := hex.DecodeString(row.FileID)
		if err != nil || len(id) != 20 || row.FileID != strings.ToLower(row.FileID) || ids[row.FileID] || len(row.Domain) > 256 || len(row.RelativePath) > 2048 {
			return invalid
		}
		ids[row.FileID] = true
		switch row.Flags {
		case 1:
			if row.Status == "PRESENT" {
				if !add(row.Artifact) {
					return invalid
				}
			} else if row.Status == "MISSING" && row.Artifact == "" {
				missing++
			} else {
				return invalid
			}
		case 2, 4:
			if row.Status != "NOT_REGULAR_FILE" || row.Artifact != "" {
				return invalid
			}
		default:
			return invalid
		}
	}
	for _, artifact := range backup.UnlistedArtifacts {
		if !add(artifact) {
			return invalid
		}
	}
	if missing != backup.MissingFiles || len(seen) != len(allowed)-1 {
		return invalid
	}
	return nil
}

// IOSReceiptMatchesInventory checks that a reported receipt is the file next to the captured manifest.
func IOSReceiptMatchesInventory(backup *IOSBackupSummary, inputs map[string]string) bool {
	if backup.DecryptionReceipt == "" {
		return true
	}
	for name, artifact := range inputs {
		if artifact == backup.ControlArtifacts["Manifest.db"] && path.Base(name) == "Manifest.db" {
			return inputs[path.Join(path.Dir(name), "info.json")] == backup.DecryptionReceipt
		}
	}
	return false
}

// ValidateIOSBrowserOriginals checks the optional first-party projections
// against the snapshot that was sealed before running the adapter.
func ValidateIOSBrowserOriginals(response MVTResponse, hashes map[string]string) error {
	if len(response.BrowserOriginals) == 0 && response.SafariOriginals == nil {
		return nil
	}
	invalid := errors.New("invalid original iOS browser projection")
	backup := response.Mode == "IOS_BACKUP_IMPORT"
	filesystem := response.Mode == "IOS_FILESYSTEM_IMPORT"
	if !response.Executed || (!backup && !filesystem) || len(response.BrowserOriginals) > 4 ||
		(filesystem && len(response.BrowserOriginals) != 0) {
		return invalid
	}
	byArtifact := make(map[string]string, len(response.Inputs))
	for name, artifact := range response.Inputs {
		byArtifact[artifact] = hashes[name]
	}
	for module, original := range response.BrowserOriginals {
		switch module {
		case "chrome_history", "chrome_favicon", "firefox_history", "firefox_favicon":
		default:
			return invalid
		}
		if !validIOSBrowserOriginal(original, byArtifact) {
			return invalid
		}
	}
	if safari := response.SafariOriginals; safari != nil {
		if safari.Sources == nil || safari.LimitReached && len(safari.Sources) != 0 {
			return invalid
		}
		files, rows := 0, 0
		seen := make(map[string]bool)
		for module, originals := range safari.Sources {
			if module != "safari_history" && module != "safari_browser_state" {
				return invalid
			}
			for artifact, original := range originals {
				if artifact != original.Artifact || seen[artifact] || !validIOSBrowserOriginal(original, byArtifact) {
					return invalid
				}
				seen[artifact] = true
				files++
				rows += len(original.Keys)
			}
		}
		if files > 32 || rows > 4096 {
			return invalid
		}
	}
	return nil
}

func validIOSBrowserOriginal(original IOSBrowserOriginal, byArtifact map[string]string) bool {
	if len(original.SHA256) != 64 || original.SHA256 != byArtifact[original.Artifact] || len(original.Keys) > 2048 {
		return false
	}
	switch original.Status {
	case "READ":
		if original.Keys == nil {
			return false
		}
		for _, key := range original.Keys {
			data, err := hex.DecodeString(key)
			if err != nil || len(data) != 32 || key != strings.ToLower(key) {
				return false
			}
		}
		return true
	case "SIDECAR_PRESENT", "UNSUPPORTED_DATABASE", "COMPARISON_LIMIT":
		return original.Keys == nil
	default:
		return false
	}
}
