package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

const diagnosticReplayIndex = "ios.diagnostic.replay.json"

func replayDiagnosticArchive(ctx context.Context, v *vault.Vault, r *model.Report, log *audit.Log, mapping map[string]string, expectedDiagnostic bool) (bool, error) {
	index := mapping[diagnosticReplayIndex]
	repeated := index != ""
	if !repeated {
		index = mapping["backup.json"]
	}
	if index == "" && !expectedDiagnostic {
		return false, nil
	}
	check := model.Check{ID: "source-diagnostic-archive", Status: "FAILED", Reason: "The saved diagnostic archive index or chunk references are invalid", Tool: "guard-diagnostic-replay/0.1.0", Artifact: index}
	reject := func() (bool, error) {
		r.Checks = append(r.Checks, check)
		return true, log.Append("analysis", check.ID, check.Status)
	}
	if index == "" || (repeated && mapping["backup.json"] != "") {
		return reject()
	}
	raw, err := v.ReadVerified(index)
	if err != nil {
		return true, err
	}
	check.ArtifactSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	var backup vault.Backup
	if len(raw) > vault.MaxBackupIndexBytes || json.Unmarshal(raw, &backup) != nil {
		if expectedDiagnostic || repeated {
			return reject()
		}
		return false, nil
	}
	if backup.Kind != vault.IOSDiagnosticArchive && !expectedDiagnostic && !repeated {
		return false, nil
	}
	if backup.Kind != vault.IOSDiagnosticArchive || backup.Schema != 1 || backup.Size < 0 || backup.Size > vault.MaxBackupSize ||
		backup.ContentAssessment != "NOT_ANALYZED" || !remapDiagnosticChunks(&backup, index, repeated, mapping, v.Entries) {
		return reject()
	}
	raw, err = json.Marshal(backup)
	if err != nil {
		return true, err
	}
	if err = v.Put(diagnosticReplayIndex, raw); err != nil {
		return true, err
	}
	check.Artifact, check.ArtifactSHA256 = diagnosticReplayIndex, fmt.Sprintf("%x", sha256.Sum256(raw))
	check.Status = "COMPLETED"
	check.Reason = "Signed historical archive bytes were mapped to the derivative case. Assembly and archive validation are recorded separately."
	if !backup.Complete {
		check.Status, check.Reason = "PARTIAL", "The source retained an incomplete archive. Its available bytes were preserved."
	}
	r.Checks = append(r.Checks, check)
	if err = log.Append("analysis", check.ID, check.Status); err != nil {
		return true, err
	}
	return true, recordDiagnosticInventory(ctx, v, r, log, backup)
}

func remapDiagnosticChunks(backup *vault.Backup, index string, repeated bool, mapping map[string]string, entries []vault.Entry) bool {
	if int64(len(backup.Chunks)) != (backup.Size+vault.BackupChunkSize-1)/vault.BackupChunkSize {
		return false
	}
	sizes := make(map[string]int, len(entries))
	for _, entry := range entries {
		sizes[entry.Name] = entry.Size
	}
	seen := make(map[string]bool, len(backup.Chunks))
	for i, original := range backup.Chunks {
		mapped := mapping[original]
		size, exists := sizes[mapped]
		expected := min(int64(vault.BackupChunkSize), backup.Size-int64(i)*vault.BackupChunkSize)
		if !exists || seen[mapped] || mapped == index || int64(size) != expected ||
			(!repeated && original != fmt.Sprintf("backup.%04d.bin", i)) {
			return false
		}
		seen[mapped] = true
		backup.Chunks[i] = mapped
	}
	return true
}
