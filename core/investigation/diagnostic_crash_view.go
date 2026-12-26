package investigation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/vault"
)

type IOSCrashRecord struct {
	Member string                     `json:"member"`
	IPS    *acquisition.DiagnosticIPS `json:"ips"`
}

type IOSCrashContextView struct {
	CaseID       string                            `json:"case_id"`
	SHA256       string                            `json:"sha256"`
	SourceSHA256 string                            `json:"source_sha256"`
	Coverage     acquisition.DiagnosticIPSCoverage `json:"coverage"`
	Records      []IOSCrashRecord                  `json:"records"`
	Omitted      int                               `json:"records_omitted"`
}

// IOSCrashContext selects scoped IPS data from verified, preserved archive bytes.
func (s *Service) IOSCrashContext(parent context.Context, caseID string) (*IOSCrashContextView, error) {
	var view *IOSCrashContextView
	err := s.inspectCaseArtifact(parent, caseID, "OPENING_IOS_CRASH_CONTEXT", diagnosticCrashBodyCheck, diagnosticInventoryArtifact,
		func(ctx context.Context, opened *vault.Vault, digest string) error {
			var err error
			view, err = readIOSCrashContext(ctx, opened, digest)
			return err
		})
	if err != nil {
		return nil, err
	}
	return view, nil
}

func readIOSCrashContext(ctx context.Context, opened *vault.Vault, digest string) (*IOSCrashContextView, error) {
	const artifact = diagnosticInventoryArtifact
	var inventoryEntry, backupEntry vault.Entry
	for _, entry := range opened.Entries {
		switch entry.Name {
		case artifact:
			inventoryEntry = entry
		case "backup.json", diagnosticReplayIndex:
			if backupEntry.Name != "" {
				return nil, errors.New("ambiguous signed diagnostic archive index")
			}
			backupEntry = entry
		}
	}
	if inventoryEntry.SHA256 != digest || inventoryEntry.Size > 16<<20 || backupEntry.Name == "" || backupEntry.Size > vault.MaxBackupIndexBytes {
		return nil, errors.New("diagnostic inventory or archive index failed verification")
	}
	saved, err := opened.ReadVerified(artifact)
	if err != nil {
		return nil, err
	}
	var format struct {
		Schema int `json:"schema"`
	}
	if json.Unmarshal(saved, &format) != nil || (format.Schema != 1 && format.Schema != acquisition.DiagnosticInventorySchema) {
		return nil, errors.New("unsupported signed diagnostic inventory format")
	}
	raw, err := opened.ReadVerified(backupEntry.Name)
	if err != nil {
		return nil, err
	}
	var backup vault.Backup
	if json.Unmarshal(raw, &backup) != nil || backup.Schema != 1 || backup.ContentAssessment != "NOT_ANALYZED" {
		return nil, errors.New("invalid signed diagnostic archive index")
	}
	inventory, err := acquisition.InventoryDiagnosticArchive(ctx, opened, backup)
	if err != nil {
		return nil, err
	}
	if format.Schema == 1 {
		// Verify the same fields that the earlier signed inventory recorded.
		inventory.Schema = 1
		for _, member := range inventory.Members {
			if member.IPS != nil && member.IPS.Body != nil {
				member.IPS.Body.Stack = nil
			}
		}
	}
	actual, err := json.Marshal(inventory)
	if err != nil || !bytes.Equal(actual, saved) || inventory.IPSCoverage == nil || inventory.IPSCoverage.Parsed == 0 {
		return nil, errors.New("signed diagnostic context and preserved original do not agree")
	}
	view := &IOSCrashContextView{CaseID: opened.ID, SHA256: digest, SourceSHA256: inventory.SourceSHA256,
		Coverage: *inventory.IPSCoverage, Records: []IOSCrashRecord{}}
	for _, member := range inventory.Members {
		if member.IPS == nil {
			continue
		}
		if member.IPS.State == "REPORT_LIMIT" {
			view.Omitted++
			continue
		}
		view.Records = append(view.Records, IOSCrashRecord{Member: member.Name, IPS: member.IPS})
	}
	return view, nil
}
