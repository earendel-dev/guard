package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

const iosMVTFindingSourcesArtifact = "ios.mvt.sources.json"

type iosMVTSourceModule struct {
	fileID, domain, manifestPath, timestamp string
}

// These are backup files selected by the pinned mvt-ios modules. A path from
// an alert alone is never used to open evidence or assign a citation.
var iosMVTSourceModules = map[string]iosMVTSourceModule{
	"datausage":       {"0d609c54856a9bb2d56729df1d68f2958a88426b", "WirelessDomain", "Library/Databases/DataUsage.sqlite", "first_isodate"},
	"id_status_cache": {"6b97989189901ceaa4e5be9b7f05fb584120e27b", "HomeDomain", "Library/Preferences/com.apple.identityservices.idstatuscache.plist", "isodate"},
	"chrome_history":  {"faf971ce92c3ac508c018dce1bef2a8b8e9838f1", "AppDomain-com.google.chrome.ios", "Library/Application Support/Google/Chrome/Default/History", "isodate"},
	"chrome_favicon":  {"55680ab883d0fdcffd94f959b1632e5fbbb18c5b", "AppDomain-com.google.chrome.ios", "Library/Application Support/Google/Chrome/Default/Favicons", "isodate"},
	"firefox_history": {"2e57c396a35b0d1bcbc624725002d98bd61d142b", "AppDomainGroup-group.org.mozilla.ios.Firefox", "profile.profile/browser.db", "isodate"},
	"firefox_favicon": {"2e57c396a35b0d1bcbc624725002d98bd61d142b", "AppDomainGroup-group.org.mozilla.ios.Firefox", "profile.profile/browser.db", "isodate"},
}

func (module iosMVTSourceModule) preservedBlob(blobs map[string]iosBackupBlob) (iosBackupBlob, bool) {
	blob, ok := blobs[module.fileID[:2]+"/"+module.fileID]
	return blob, ok && blob.source.Domain == module.domain && blob.source.ManifestPath == module.manifestPath
}

type iosMVTIndexedRow struct {
	Index      int
	ReportedAt *time.Time
}

func recordIOSMVTFindingSources(r *model.Report, v *vault.Vault, log *audit.Log, capture acquisition.Import, result modules.MVTResponse) (map[string]mvtFindingSource, error) {
	refs, scoped := iosMVTFindingSources(capture, result)
	if scoped == 0 {
		return nil, nil
	}
	data, err := json.Marshal(struct {
		Schema int                         `json:"schema"`
		Scoped int                         `json:"scoped_observations"`
		Source map[string]mvtFindingSource `json:"source_by_finding"`
	}{Schema: 1, Scoped: scoped, Source: refs})
	if err != nil {
		return nil, err
	}
	if err := v.Put(iosMVTFindingSourcesArtifact, data); err != nil {
		return nil, err
	}
	check := model.Check{ID: "ios-mvt-source-references", Status: "PARTIAL", Tool: "guard-ios-mvt-references/1",
		Artifact: iosMVTFindingSourcesArtifact, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(data)),
		Reason: fmt.Sprintf("Preserved source and unique MVT row verified for %d of %d scoped observations. The scope covers DataUsage, Identity Services, Manifest.db and supported Safari, Chrome and Firefox modules. Observations without a verified row retain the backup inventory citation.", len(refs), scoped)}
	if capture.Format == acquisition.FormatIOSFilesystem {
		check.Reason = fmt.Sprintf("Preserved source and unique MVT row verified for %d of %d scoped observations from Safari files in the saved filesystem. Other observations retain the filesystem inventory citation.", len(refs), scoped)
	}
	r.Checks = append(r.Checks, check)
	return refs, log.Append("analysis", check.ID, check.Status)
}

func iosMVTFindingSources(capture acquisition.Import, result modules.MVTResponse) (map[string]mvtFindingSource, int) {
	refs := map[string]mvtFindingSource{}
	filesystem := capture.Format == acquisition.FormatIOSFilesystem && result.Mode == "IOS_FILESYSTEM_IMPORT"
	if !result.Executed || (!filesystem && result.Mode != "IOS_BACKUP_IMPORT") || len(result.Findings) == 0 {
		return refs, 0
	}
	var alerts []mvtAlert
	if json.Unmarshal([]byte(result.Outputs["alerts.json"]), &alerts) != nil || len(alerts) != len(result.Findings) {
		return refs, 0
	}
	blobs := iosBackupBlobs(capture, result.Backup)
	manifest, manifestRows := iosMVTManifestSource(capture, result.Backup)
	if filesystem {
		blobs = iosFilesystemSafariBlobs(capture, result)
	}
	index := make(map[string]map[[32]byte]iosMVTIndexedRow, len(iosMVTSourceModules))
	scoped := 0
	for i, alert := range alerts {
		if filesystem && alert.Module != "safari_history" && alert.Module != "safari_browser_state" {
			continue
		}
		blob, timestamp, known := iosMVTAlertSource(alert.Module, alert.Event, blobs, manifest, manifestRows)
		if !known {
			continue
		}
		scoped++
		finding := result.Findings[i]
		if blob.artifact == "" || finding.ID != fmt.Sprintf("mvt-%d", i+1) || finding.Artifact != capture.InventoryArtifact() ||
			finding.Detail != mvtFindingDetail(alert.Message) {
			continue
		}
		file := alert.Module + ".json"
		if _, ok := index[alert.Module]; !ok {
			index[alert.Module] = indexIOSMVTOutput(result.Outputs[file], timestamp)
		}
		fingerprint, _, valid := iosMVTRecord(alert.Event, timestamp)
		row := index[alert.Module][fingerprint]
		if !valid || row.Index <= 0 {
			continue
		}
		sourcePath := blob.source.ManifestPath
		if filesystem {
			sourcePath = blob.source.Path
		}
		ref := mvtFindingSource{Artifact: blob.artifact, SHA256: blob.source.SHA256,
			Output: model.FindingOutputReference{SourcePath: sourcePath, ResultFile: file, ResultRow: row.Index, AlertRow: i + 1, ReportedAt: row.ReportedAt}}
		if blob.source.ReceiptSHA256 != "" {
			ref.SHA256, ref.PayloadSHA256 = blob.source.ReceiptSHA256, blob.source.SHA256
		}
		refs[finding.ID] = ref
	}
	return refs, scoped
}

func iosFilesystemSafariBlobs(capture acquisition.Import, result modules.MVTResponse) map[string]iosBackupBlob {
	blobs := map[string]iosBackupBlob{}
	if !capture.Complete || result.FilesystemRoot == "" {
		return blobs
	}
	prefix := path.Join(result.FilesystemRoot, "private/var/mobile") + "/"
	for _, file := range capture.Files {
		if file.Status != "PRESERVED" || len(file.SHA256) != 64 || !strings.HasPrefix(file.Path, prefix) {
			continue
		}
		relative := strings.TrimPrefix(file.Path, prefix)
		if !isSafariBackupPath(relative, "History.db") && !isSafariBackupPath(relative, "BrowserState.db") {
			continue
		}
		enginePath := "private/var/mobile/" + relative
		blobs[enginePath] = iosBackupBlob{artifact: file.Artifact,
			source: iosWebSource{Path: file.Path, SHA256: file.SHA256, ReceiptSHA256: file.ReceiptSHA256, ManifestPath: relative}}
	}
	return blobs
}

func iosMVTManifestSource(capture acquisition.Import, backup *modules.IOSBackupSummary) (iosBackupBlob, map[string]modules.IOSBackupRecord) {
	if backup == nil || !backup.ManifestAssessed || !capture.Complete || capture.Format != acquisition.FormatIOSBackup {
		return iosBackupBlob{}, nil
	}
	for _, item := range capture.Files {
		if item.Artifact == backup.ControlArtifacts["Manifest.db"] && item.Status == "PRESERVED" &&
			path.Base(item.Path) == "Manifest.db" && len(item.SHA256) == 64 {
			rows := make(map[string]modules.IOSBackupRecord, len(backup.ManifestRecords))
			for _, row := range backup.ManifestRecords {
				rows[row.FileID] = row
			}
			return iosBackupBlob{artifact: item.Artifact, source: iosWebSource{Path: item.Path, SHA256: item.SHA256, ReceiptSHA256: item.ReceiptSHA256, ManifestPath: "Manifest.db"}}, rows
		}
	}
	return iosBackupBlob{}, nil
}

func iosMVTAlertSource(module string, event json.RawMessage, blobs map[string]iosBackupBlob, manifest iosBackupBlob, rows map[string]modules.IOSBackupRecord) (iosBackupBlob, string, bool) {
	if fixed, ok := iosMVTSourceModules[module]; ok {
		blob, preserved := fixed.preservedBlob(blobs)
		if !preserved {
			return iosBackupBlob{}, fixed.timestamp, true
		}
		return blob, fixed.timestamp, true
	}
	switch module {
	case "safari_history", "safari_browser_state":
		var record safariRecord
		if json.Unmarshal(event, &record) == nil {
			if module == "safari_history" {
				blob := blobs[record.HistoryPath]
				if isSafariBackupPath(blob.source.ManifestPath, "History.db") {
					return blob, "isodate", true
				}
			} else {
				blob := blobs[record.StatePath]
				if isSafariBackupPath(blob.source.ManifestPath, "BrowserState.db") {
					return blob, "last_viewed_timestamp", true
				}
			}
		}
		return iosBackupBlob{}, "", true
	case "manifest":
		var record iosMVTManifestRow
		if json.Unmarshal(event, &record) == nil {
			original, found := rows[record.FileID]
			if found && record.agrees(original) {
				return manifest, "", true
			}
		}
		return iosBackupBlob{}, "", true
	default:
		return iosBackupBlob{}, "", false
	}
}

func mvtFindingDetail(message string) string {
	if len(message) > 2048 {
		runes := []rune(message)
		if len(runes) > 2048 {
			return string(runes[:2048])
		}
	}
	return message
}

func indexIOSMVTOutput(data, timestamp string) map[[32]byte]iosMVTIndexedRow {
	var rows []json.RawMessage
	if json.Unmarshal([]byte(data), &rows) != nil || len(rows) > 10000 {
		return nil
	}
	index := make(map[[32]byte]iosMVTIndexedRow, len(rows))
	for i, raw := range rows {
		digest, at, valid := iosMVTRecord(raw, timestamp)
		if !valid {
			continue
		}
		if _, repeated := index[digest]; repeated {
			index[digest] = iosMVTIndexedRow{}
		} else {
			index[digest] = iosMVTIndexedRow{Index: i + 1, ReportedAt: at}
		}
	}
	return index
}

func iosMVTRecord(raw json.RawMessage, timestamp string) (digest [32]byte, reportedAt *time.Time, valid bool) {
	if !utf8.Valid(raw) || !evidenceJSONUnambiguous(raw) {
		return digest, nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var row map[string]any
	if decoder.Decode(&row) != nil || len(row) == 0 {
		return digest, nil, false
	}
	// The MVT alert serializer moves this field outside the event object.
	delete(row, "matched_indicator")
	if len(row) == 0 {
		return digest, nil, false
	}
	if value, ok := row[timestamp].(string); ok {
		if at, err := time.Parse("2006-01-02 15:04:05.000000", strings.TrimSpace(value)); err == nil && at.Year() >= 2001 && at.Year() < 2100 {
			reportedAt = &at
		}
	}
	data, err := json.Marshal(row)
	if err != nil {
		return digest, nil, false
	}
	return sha256.Sum256(data), reportedAt, true
}
