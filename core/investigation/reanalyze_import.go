package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func replayImportedCase(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, mapping map[string]string) error {
	inventory := "androidqf.import.json"
	count := 0
	for _, name := range []string{"androidqf.import.json", "ios.import.json", "ios-filesystem.import.json", "bugreport.import.json", "intrusion.import.json", "samsung.import.json"} {
		if _, exists := mapping[name]; exists {
			inventory = name
			count++
		}
	}
	if count != 1 {
		return errors.New("ambiguous saved capture formats")
	}
	data, err := v.Read(mapping[inventory])
	if err != nil {
		return err
	}
	var imported acquisition.Import
	maximum := 4 << 20
	if inventory == "androidqf.import.json" {
		maximum = acquisition.AndroidQFInventoryBytes
	}
	if inventory == "ios.import.json" || inventory == "ios-filesystem.import.json" {
		maximum = acquisition.IOSBackupInventoryBytes
	}
	if len(data) > maximum || json.Unmarshal(data, &imported) != nil {
		return errors.New("invalid saved import inventory")
	}
	if imported.Format != "" && imported.Format != acquisition.FormatAndroidQF && imported.Format != acquisition.FormatIOSBackup && imported.Format != acquisition.FormatIOSFilesystem && imported.Format != acquisition.FormatBugreport && imported.Format != acquisition.FormatIntrusionLogs && imported.Format != acquisition.FormatSamsungBackup {
		return errors.New("unsupported saved import format")
	}
	if imported.InventoryArtifact() != inventory || imported.IOSDecryptionReceipt && imported.Format != acquisition.FormatIOSBackup {
		return errors.New("saved format contradicts inventory identity")
	}
	for i := range imported.Files {
		for k, original := range imported.Files[i].Chunks {
			mapped, ok := mapping[original]
			if !ok {
				return errors.New("saved import omitted an original file chunk")
			}
			imported.Files[i].Chunks[k] = mapped
		}
		if !imported.Complete && imported.Files[i].Status == "NOT_IMPORTED" {
			continue
		}
		mapped, ok := mapping[imported.Files[i].Artifact]
		if !ok {
			return errors.New("saved import omitted an evidence reference")
		}
		imported.Files[i].Artifact = mapped
	}
	if imported.Container != nil {
		for i, name := range imported.Container.Chunks {
			mapped, ok := mapping[name]
			if !ok {
				return errors.New("saved import omitted an original ZIP chunk")
			}
			imported.Container.Chunks[i] = mapped
		}
	}
	var archive *process.EvidenceArchive
	var captureError error
	if imported.Complete {
		archive, err = acquisition.SnapshotImported(ctx, &imported, v)
		if err != nil {
			return err
		}
		if archive != nil {
			defer archive.Close()
		}
	} else {
		captureError = errors.New("original import was incomplete")
	}
	data, err = json.Marshal(imported)
	if err != nil {
		return err
	}
	if err = v.Put(inventory, data); err != nil {
		return err
	}
	if imported.IOSUnlocked && mapping[encryptedIOSInventory] != encryptedIOSInventory {
		return errors.New("saved unlock lacks the preserved original encrypted backup index")
	}
	id := "androidqf-import"
	if imported.Format == acquisition.FormatIOSBackup {
		id = "ios-backup-import"
	} else if imported.Format == acquisition.FormatIOSFilesystem {
		id = "ios-filesystem-import"
	} else if imported.Format == acquisition.FormatBugreport {
		id = "bugreport-import"
	} else if imported.Format == acquisition.FormatIntrusionLogs {
		id = "intrusion-logs-import"
	} else if imported.Format == acquisition.FormatSamsungBackup {
		id = "samsung-backup-import"
	}
	check := model.Check{ID: id, Status: "COMPLETED", Reason: "Every preserved source file remapped and authenticated; original directory or ZIP not reopened", Tool: "guard-replay", Artifact: inventory,
		ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	saved := &model.SavedInput{Format: imported.Format, Inventory: inventory, PreservedBytes: imported.TotalBytes, Complete: imported.Complete}
	for _, file := range imported.Files {
		if file.Status == "PRESERVED" {
			saved.PreservedFiles++
		}
	}
	if c := imported.Container; c != nil && c.Complete {
		saved.ArchiveBytes, saved.OriginalSHA256 = &c.Size, c.SHA256
	}
	if scope := imported.IOSZIPProjection; scope != nil {
		check.Status, check.Reason = "PARTIAL", iosZIPProjectionReason(imported)
		saved.Complete, saved.ArchiveEntries, saved.ArchiveScope = false, &scope.Entries, savedIOSArchiveScope(imported)
	}
	r.Acquisition = &model.Acquisition{Method: "SAVED_CAPTURE_IMPORT", SideEffects: "Offline reanalysis of verified saved files.", Saved: saved}
	if captureError != nil {
		check.Status, check.ReasonCode = "PARTIAL", "IMPORT_CAPTURE_INCOMPLETE"
		check.Reason = "The original import was incomplete. Available captured bytes were retained. Analysis did not start."
		if imported.Container != nil && imported.Container.Complete {
			check.ReasonCode = "IMPORT_ARCHIVE_ONLY"
			check.Reason = "The complete original ZIP was retained from an incomplete import. Analysis did not start."
		}
	}
	r.Checks = append(r.Checks, check)
	if imported.Format == "" || imported.Format == acquisition.FormatAndroidQF {
		if err = appendImportSourceChecks(r, v, imported); err != nil {
			return err
		}
	}
	if err = analyzeImportedMVT(ctx, c, r, v, log, imported, archive, captureError); err != nil {
		return err
	}
	if err = analyzeImportedNative(ctx, c, r, v, log, imported); err != nil {
		return err
	}
	for _, id := range []string{"ios-live-acquisition", "ios-backup-decryption", "firmware", "baseband", "runtime-os-telemetry"} {
		r.Checks = append(r.Checks, model.Check{ID: id, Status: "NOT_AVAILABLE", Reason: "Not integrated into imported-case replay", Tool: id})
	}
	return nil
}

func savedIOSArchiveScope(imported acquisition.Import) *model.SavedArchiveScope {
	scope := &model.SavedArchiveScope{
		Ready: imported.Complete,
		Files: make([]model.SavedArchiveFile, 0, len(imported.Files)+len(imported.IOSZIPProjection.Skipped)),
	}
	for _, file := range imported.Files {
		path := file.ArchivePath
		if path == "" {
			path = file.Path
		}
		scope.Files = append(scope.Files, model.SavedArchiveFile{Path: path, Preserved: file.Status == "PRESERVED"})
	}
	for _, file := range imported.IOSZIPProjection.Skipped {
		scope.Files = append(scope.Files, model.SavedArchiveFile{Path: file.Path, SkipReason: file.Reason})
	}
	return scope
}

func largeIOSZIPReplaySize(source *vault.Vault) (int64, map[string]bool, error) {
	raw, err := source.ReadVerified("ios-filesystem.import.json")
	if err != nil {
		return 0, nil, err
	}
	var imported acquisition.Import
	if len(raw) > 4<<20 || json.Unmarshal(raw, &imported) != nil || imported.Format != acquisition.FormatIOSFilesystem {
		return 0, nil, errors.New("invalid saved iOS filesystem inventory")
	}
	if imported.IOSZIPProjection == nil || imported.Container == nil || !imported.Container.Complete {
		return 0, nil, nil
	}
	archive := imported.Container
	if archive.Size <= vault.MaxImportedZIPSize || archive.Size > vault.MaxBackupSize || archive.SHA256 != imported.SourceSHA256 ||
		int64(len(archive.Chunks)) != (archive.Size+vault.BackupChunkSize-1)/vault.BackupChunkSize {
		return 0, nil, errors.New("invalid large iOS ZIP derivative size")
	}
	items := map[string]int{}
	for _, entry := range source.Entries {
		items[entry.Name] = entry.Size
	}
	chunks := make(map[string]bool, len(archive.Chunks))
	for i, name := range archive.Chunks {
		if name != vault.BackupChunkName(i) || int64(items[name]) != min(vault.BackupChunkSize, archive.Size-int64(i)*vault.BackupChunkSize) {
			return 0, nil, errors.New("invalid large iOS ZIP derivative chunk map")
		}
		chunks[name] = true
	}
	return archive.Size, chunks, nil
}

func iosZIPProjectionReason(imported acquisition.Import) string {
	reason := fmt.Sprintf("The complete ZIP was preserved. %d of %d archive entries are in the reviewed analysis inventory. Remaining entries were not analyzed.", len(imported.Files), imported.IOSZIPProjection.Entries)
	if skipped := len(imported.IOSZIPProjection.Skipped); skipped != 0 {
		reason += fmt.Sprintf(" %d supported file groups exceeded the analysis size limits. Their paths and reasons are in the signed inventory.", skipped)
	}
	return reason
}

// A full saved iOS ZIP uses the canonical ordered container chunk names.
// Keep these names in a derivative so original recovery can check the layout.
func originalIOSZIPChunks(v *vault.Vault, inventory string) (map[string]bool, error) {
	raw, err := v.ReadVerified(inventory)
	if err != nil {
		return nil, err
	}
	var input struct {
		Container *acquisition.Container     `json:"container"`
		Files     []acquisition.ImportedFile `json:"files"`
	}
	if len(raw) > acquisition.IOSBackupInventoryBytes || json.Unmarshal(raw, &input) != nil {
		return nil, errors.New("invalid saved iOS inventory for original ZIP replay")
	}
	names := make(map[string]bool)
	if input.Container != nil {
		for i, name := range input.Container.Chunks {
			if name == vault.ImportedZIPChunkName(i) {
				names[name] = true
			}
		}
	}
	if inventory == encryptedIOSInventory {
		names[inventory] = true
		for _, file := range input.Files {
			// These names belong to an independently inventoried import.
			// Keep them together for recovery and repeated reanalysis.
			if !strings.HasPrefix(file.Artifact, "qf.") || !strings.HasSuffix(file.Artifact, ".bin") {
				return nil, errors.New("invalid encrypted backup artifact name")
			}
			names[file.Artifact] = true
			for _, name := range file.Chunks {
				if !strings.HasPrefix(name, file.Artifact+".") {
					return nil, errors.New("invalid encrypted backup chunk name")
				}
				names[name] = true
			}
		}
	}
	return names, nil
}
