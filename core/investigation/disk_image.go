package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

const diskImageInventoryArtifact = "disk-image.inventory.json"
const diskImageAnalysisMode = "ANALYZING_DISK_IMAGE"
const diskImageAnalysisMethod = "SAVED_DISK_IMAGE_ANALYSIS"

// AnalyzeDiskImage preserves the owner-selected image. Raw bytes and readable
// filesystem files are submitted separately to the enrolled scanners.
func AnalyzeDiskImage(ctx context.Context, c Config, path string, consent bool) (*model.Report, string, error) {
	return preserveBackup(ctx, c, path, vault.DiskImage, consent, true)
}

func (s *Service) AnalyzeDiskImage(parent context.Context, path string, consent bool) (string, error) {
	return s.offlineSession(parent, diskImageAnalysisMode, func(ctx context.Context) (*model.Report, string, error) {
		return AnalyzeDiskImage(ctx, s.config, path, consent)
	})
}

func scanDiskImageBytes(ctx context.Context, c Config, v *vault.Vault, r *model.Report, log *audit.Log, b vault.Backup, receiptHash string) error {
	if !b.Complete || b.Size == 0 || ctx.Err() != nil {
		return nil
	}
	if err := checkpointOfflineIntegrity(ctx); err != nil {
		return err
	}
	source := apkSignatureInput{name: "backup.json", hash: b.SHA256, size: b.Size,
		large: &largeAPKPayload{Chunks: b.Chunks, TransportBytes: b.Size, ReceiptSHA256: receiptHash}}
	before := len(r.Checks)
	if err := analyzeLargeNative(ctx, c, r, v, log, []apkSignatureInput{source}, "disk-image-bytes", "disk image", nil, nil); err != nil {
		return err
	}
	var check *model.Check
	for i := range r.Checks {
		if r.Checks[i].ID == "backup-content-analysis" {
			check = &r.Checks[i]
			break
		}
	}
	if check == nil {
		return errors.New("disk image analysis check is missing")
	}
	check.ReasonCode = "DISK_IMAGE_NO_SCANNER"
	check.Reason = "No enrolled scanner produced a result for the stored image bytes. The original remains available."
	for _, result := range r.Checks[before:] {
		if result.Status == "COMPLETED" || result.Status == "PARTIAL" {
			check.Status, check.ReasonCode, check.Reason = "PARTIAL", "DISK_IMAGE_BYTES_ONLY", "This check covers the stored image bytes. See the separate filesystem and file scanning checks for their coverage."
			break
		}
	}
	return log.Append("analysis", check.ID, check.Status)
}

func recordDiskImageInventory(ctx context.Context, v *vault.Vault, r *model.Report, log *audit.Log, backup vault.Backup) error {
	check := model.Check{ID: "disk-image-inventory", Status: "NOT_RUN", Reason: "A complete preserved disk image is required", Tool: "guard-disk-image/0.1.0"}
	if backup.Complete && ctx.Err() == nil {
		if err := log.Append("analysis", check.ID, "STARTED"); err != nil {
			return err
		}
		inventory, err := acquisition.InventoryDiskImage(ctx, v, backup)
		switch {
		case ctx.Err() != nil:
			check.Reason = "Disk image inventory cancelled. The exact original remains preserved."
		case err != nil:
			check.Status, check.Reason = "FAILED", "Disk image headers could not be read from the verified original"
			check.Artifact = "disk-image.failure.json"
			if err := preserveWorkerFailure(v, check.Artifact, err); err != nil {
				return err
			}
		default:
			check.Status, check.Reason = "PARTIAL", "No supported image header was recognized or verified"
			switch inventory.Layout {
			case "GPT":
				check.Reason = fmt.Sprintf("%d partitions recorded from the verified primary GPT. Backup GPT status: %s. File contents were not opened.", len(inventory.Partitions), inventory.BackupGPT)
			case "MBR":
				check.Reason = fmt.Sprintf("%d primary MBR records checked. Recognized partition header signatures are listed in the inventory. Logical partitions and file contents were not opened.", len(inventory.Partitions))
			case "FILESYSTEM_SIGNATURE":
				check.Reason = fmt.Sprintf("%s header signature detected. File contents were not opened.", inventory.Signature)
			case "ANDROID_SPARSE_SIGNATURE":
				check.Reason = "Android sparse signature detected. The image was not expanded."
			}
			check.Artifact = diskImageInventoryArtifact
			data, err := json.Marshal(inventory)
			if err != nil {
				return err
			}
			if err := v.Put(check.Artifact, data); err != nil {
				return err
			}
			check.ArtifactSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
		}
	}
	r.Checks = append(r.Checks, check)
	return log.Append("analysis", check.ID, check.Status)
}

// savedDiskImageReplay keeps exact original chunk names so the derivative can
// also restore the backup using the signed opaque backup schema.
func savedDiskImageReplay(v *vault.Vault) (*vault.Backup, map[string]bool, error) {
	present := false
	for _, entry := range v.Entries {
		if entry.Name == "backup.json" {
			present = true
			break
		}
	}
	if !present {
		return nil, nil, nil
	}
	data, err := v.ReadVerified("backup.json")
	if err != nil {
		return nil, nil, err
	}
	var b vault.Backup
	if len(data) > vault.MaxBackupIndexBytes || json.Unmarshal(data, &b) != nil {
		return nil, nil, errors.New("invalid signed backup index")
	}
	if b.Kind != vault.DiskImage || !b.Complete {
		return nil, nil, nil
	}
	if b.Schema != 1 || b.ContentAssessment != "NOT_ANALYZED" || b.Size < 0 || b.Size > vault.MaxBackupSize ||
		len(b.SHA256) != 64 || int64(len(b.Chunks)) != (b.Size+vault.BackupChunkSize-1)/vault.BackupChunkSize {
		return nil, nil, errors.New("invalid signed disk image index")
	}
	names := make(map[string]bool, len(b.Chunks))
	for i, name := range b.Chunks {
		if name != vault.BackupChunkName(i) {
			return nil, nil, errors.New("invalid signed disk image chunk name")
		}
		names[name] = true
	}
	return &b, names, nil
}
