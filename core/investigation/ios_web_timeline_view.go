package investigation

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"reflect"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

type IOSSafariTimelineView struct {
	CaseID   string         `json:"case_id"`
	SHA256   string         `json:"sha256"`
	Timeline iosWebTimeline `json:"timeline"`
}

// IOSSafariTimeline checks the signed timeline against the current saved case.
func (s *Service) IOSSafariTimeline(parent context.Context, caseID string) (*IOSSafariTimelineView, error) {
	var view *IOSSafariTimelineView
	err := s.inspectCaseArtifact(parent, caseID, "OPENING_INTRUSION_TIMELINE", iosWebTimelineCheck, iosWebTimelineArtifact, func(_ context.Context, opened *vault.Vault, digest string) error {
		var err error
		view, err = readIOSSafariTimeline(opened, digest)
		return err
	})
	if err != nil {
		return nil, err
	}
	return view, nil
}

func readIOSSafariTimeline(opened *vault.Vault, digest string) (*IOSSafariTimelineView, error) {
	entries := make(map[string]vault.Entry, len(opened.Entries))
	for _, entry := range opened.Entries {
		entries[entry.Name] = entry
	}
	entry, found := entries[iosWebTimelineArtifact]
	if !found || entry.SHA256 != digest || entry.Size > 4<<20 {
		return nil, errors.New("signed Safari timeline failed identity or size verification")
	}
	raw, err := opened.ReadVerified(iosWebTimelineArtifact)
	if err != nil {
		return nil, err
	}
	var timeline iosWebTimeline
	if json.Unmarshal(raw, &timeline) != nil || (timeline.Schema != 1 && timeline.Schema != 2) || len(timeline.Links) > safariLinkLimit {
		return nil, errors.New("invalid saved Safari timeline")
	}
	raw, err = opened.ReadVerified("ios.import.json")
	if err != nil {
		return nil, err
	}
	var capture acquisition.Import
	if json.Unmarshal(raw, &capture) != nil || capture.Format != acquisition.FormatIOSBackup || !capture.Complete || len(raw) > acquisition.IOSBackupInventoryBytes || len(capture.Files) > acquisition.IOSBackupFileLimit {
		return nil, errors.New("signed iOS source inventory is unavailable")
	}
	inputs := make(map[string]string, len(capture.Files))
	hashes := make(map[string]string, len(capture.Files))
	allowed := map[string]bool{"ios.import.json": true}
	for _, file := range capture.Files {
		artifactDigest := file.SHA256
		if len(file.Chunks) > 0 {
			artifactDigest = file.ReceiptSHA256
		}
		if file.Status != "PRESERVED" || file.Path == "" || inputs[file.Path] != "" || allowed[file.Artifact] ||
			len(file.SHA256) != 64 || len(artifactDigest) != 64 || artifactDigest != entries[file.Artifact].SHA256 {
			return nil, errors.New("contradictory signed iOS source reference")
		}
		inputs[file.Path], allowed[file.Artifact] = file.Artifact, true
		hashes[file.Path] = file.SHA256
	}
	if entries["mvt.analysis.json"].Size > 24<<20 {
		return nil, errors.New("stored MVT analysis exceeds the preview budget")
	}
	raw, err = opened.ReadVerified("mvt.analysis.json")
	if err != nil {
		return nil, err
	}
	var analysis modules.MVTResponse
	if json.Unmarshal(raw, &analysis) != nil || analysis.Schema != 1 || analysis.Mode != "IOS_BACKUP_IMPORT" || !analysis.Executed ||
		!maps.Equal(analysis.Inputs, inputs) || modules.ValidateIOSBackupSummary(analysis, allowed) != nil ||
		capture.IOSDecryptionReceipt != (analysis.Backup.DecryptionReceipt != "") || !modules.IOSReceiptMatchesInventory(analysis.Backup, inputs) {
		return nil, errors.New("signed Safari timeline and saved MVT records do not agree")
	}
	var comparison *iosSafariComparison
	if timeline.Schema == 2 {
		if modules.ValidateIOSBrowserOriginals(analysis, hashes) != nil || entries[iosSafariComparisonArtifact].Size > 1<<20 {
			return nil, errors.New("signed Safari original comparison is invalid")
		}
		data, err := opened.ReadVerified(iosSafariComparisonArtifact)
		if err != nil {
			return nil, err
		}
		comparison = &iosSafariComparison{}
		expected := reconcileIOSSafariOriginals(capture, analysis)
		expected.EngineSHA256 = entries["mvt.analysis.json"].SHA256
		if json.Unmarshal(data, comparison) != nil || !reflect.DeepEqual(expected, *comparison) {
			return nil, errors.New("signed Safari comparison and saved MVT records do not agree")
		}
	}
	if !reflect.DeepEqual(buildIOSWebTimeline(capture, analysis, comparison), timeline) {
		return nil, errors.New("signed Safari timeline and saved MVT records do not agree")
	}
	return &IOSSafariTimelineView{CaseID: opened.ID, SHA256: digest, Timeline: timeline}, nil
}
