package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

const encryptedIOSBackupReason = "Encrypted original bytes retained; no decryption enrolled, manifest records unassessed and MVT backup checks NOT_RUN"
const iosBackupMetadataCheck = "ios-backup-metadata"

func inspectImportIOSMetadata(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, imported acquisition.Import, archive *process.EvidenceArchive, receipt *model.Check) error {
	if err := checkpointOfflineIntegrity(ctx); err != nil {
		return err
	}
	inputs, hashes := importedMVTInputs(imported)
	result, err := modules.RunIOSBackupMetadata(ctx, c.Python, c.PythonSHA256, *c.MVT, c.PythonSandbox, inputs, hashes, archive, imported.IOSDecryptionReceipt)
	if err == nil {
		return recordImportIOSMetadata(r, v, log, imported, result.Backup, receipt, false)
	}
	const failure = "ios.backup.failure.json"
	if err := preserveWorkerFailure(v, failure, err); err != nil {
		return err
	}
	check := model.Check{ID: iosBackupMetadataCheck, Status: "INCONCLUSIVE", Tool: "guard-ios-backup",
		Artifact: failure, Reason: "The isolated backup inspection could not verify the captured files and manifest."}
	if receipt != nil {
		receipt.Status, receipt.Artifact = "INCONCLUSIVE", failure
		receipt.Reason = "The captured plaintext copy could not be verified against its supplied receipt."
	}
	r.Checks = append(r.Checks, check)
	return log.Append("analysis", check.ID, check.Status)
}

func recordImportIOSMetadata(r *model.Report, v *vault.Vault, log *audit.Log, imported acquisition.Import, backup *modules.IOSBackupSummary, receipt *model.Check, mvtExecuted bool) error {
	const artifact = "ios.backup.json"
	metadata, err := json.Marshal(backup)
	if err != nil {
		return err
	}
	if err := v.Put(artifact, metadata); err != nil {
		return err
	}
	for name, value := range backup.Device {
		r.Device[name] = value
	}
	check := model.Check{ID: iosBackupMetadataCheck, Status: "PARTIAL", Tool: "guard-ios-backup",
		Artifact: artifact, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(metadata))}
	switch {
	case backup.Encrypted && receipt == nil:
		check.Status, check.ReasonCode, check.Reason = "BLOCKED", "IOS_BACKUP_ENCRYPTED", encryptedIOSBackupReason
	case receipt != nil:
		check.Reason = fmt.Sprintf("The readable copy contains %d manifest records and %d missing regular files.", len(backup.ManifestRecords), backup.MissingFiles)
		if imported.IOSUnlocked {
			check.Reason += " The original encrypted backup and the readable copy are preserved in the case."
		} else {
			check.Reason += " The producer retained the original encryption declaration. Only the plaintext copy and receipt were captured."
		}
		for _, input := range imported.Files {
			if input.Artifact == backup.DecryptionReceipt {
				receipt.Status, receipt.Artifact, receipt.ArtifactSHA256 = "PARTIAL", input.Artifact, input.SHA256
				receipt.Reason = "The captured plaintext files match the supplied MVT hash receipt. Its source-side hashes are producer claims."
				if imported.IOSUnlocked {
					receipt.Reason = "Guard verified the readable files against the receipt it computed from the preserved encrypted and decrypted data."
				}
				break
			}
		}
	default:
		check.Reason = fmt.Sprintf("%d manifest records with %d missing regular files. The reported snapshot state is %s. Full-device access remains unverified.", len(backup.ManifestRecords), backup.MissingFiles, backup.SnapshotState)
	}
	if !mvtExecuted && backup.ManifestAssessed {
		check.Reason += " Guard inspected the backup structure. MVT indicator checks did not run."
	}
	r.Checks = append(r.Checks, check)
	return log.Append("analysis", check.ID, check.Status)
}
