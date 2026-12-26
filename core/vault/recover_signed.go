package vault

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/earendel-dev/guard/core/audit"
)

// SignedRecoveryReceipt identifies the original signed case and its retained journal.
type SignedRecoveryReceipt struct {
	CaseID         string `json:"case_id"`
	ManifestSHA256 string `json:"manifest_sha256"`
	JournalSHA256  string `json:"working_journal_sha256"`
	Artifacts      int    `json:"artifacts"`
}

// RecoverSignedArchive makes an encrypted copy after interruption between manifest
// publication and journal cleanup. The original directory stays untouched.
func RecoverSignedArchive(ctx context.Context, root, key, destination string) (SignedRecoveryReceipt, error) {
	if root == "" || key == "" || destination == "" {
		return SignedRecoveryReceipt{}, errors.New("interrupted case, separate owner key and new archive destination are required")
	}
	if err := ctx.Err(); err != nil {
		return SignedRecoveryReceipt{}, err
	}
	root, key, destination, err := checkedRecoveryPaths(root, key, destination)
	if err != nil {
		return SignedRecoveryReceipt{}, err
	}
	original, err := readBounded(filepath.Join(root, "manifest.json"), MaxManifestBytes)
	if err != nil {
		return SignedRecoveryReceipt{}, err
	}
	manifest, expected, err := parseSignedManifest(original)
	if err != nil {
		return SignedRecoveryReceipt{}, err
	}
	if !expected["report.json.sealed"] || !expected["audit.jsonl.sealed"] {
		return SignedRecoveryReceipt{}, errors.New("signed recovery requires the original report and final audit")
	}
	files, err := interruptedInventory(root, expected)
	if err != nil {
		return SignedRecoveryReceipt{}, err
	}
	v, err := openOwnerVault(root, key, manifest)
	if err != nil {
		return SignedRecoveryReceipt{}, err
	}
	defer clear(v.key)
	defer clear(v.signing)

	journal := filepath.Join(root, "audit.pending")
	derived := journalKey(v.key, manifest.CaseID)
	defer clear(derived)
	pending, err := audit.InspectEncrypted(journal, derived, manifest.CaseID)
	if err != nil {
		return SignedRecoveryReceipt{}, err
	}
	if pending.TailStatus != "FRAME_BOUNDARY_UNANCHORED" {
		return SignedRecoveryReceipt{}, errors.New("working journal has an incomplete or invalid tail")
	}
	for _, entry := range manifest.Entries {
		if err := ctx.Err(); err != nil {
			return SignedRecoveryReceipt{}, err
		}
		// ReadVerified searches the inventory, so validate the current entry
		// directly to keep this pass linear for large signed archives.
		raw, err := v.Read(entry.Name)
		if err != nil {
			return SignedRecoveryReceipt{}, err
		}
		valid := len(raw) == entry.Size && hash(raw) == entry.SHA256
		if valid && entry.Name == "audit.jsonl" {
			final, parseErr := audit.Parse(raw)
			valid = parseErr == nil && len(final) == len(pending.Events) &&
				len(final) > 0 && final[len(final)-1].Hash == pending.Events[len(pending.Events)-1].Hash
		}
		clear(raw)
		if !valid {
			return SignedRecoveryReceipt{}, errors.New("signed evidence or final audit does not match the original")
		}
	}
	err = writeCaseArchive(ctx, root, destination, manifest, original, files, func() error {
		if _, err := interruptedInventory(root, expected); err != nil {
			return err
		}
		current, err := audit.InspectEncrypted(journal, derived, manifest.CaseID)
		if err != nil || current.CiphertextSHA256 != pending.CiphertextSHA256 {
			return errors.New("working journal changed during signed recovery")
		}
		return nil
	})
	if err != nil {
		return SignedRecoveryReceipt{}, err
	}
	return SignedRecoveryReceipt{
		CaseID: manifest.CaseID, ManifestSHA256: hash(original),
		JournalSHA256: pending.CiphertextSHA256, Artifacts: len(manifest.Entries),
	}, nil
}

// interruptedInventory permits exactly one extra file, the retained working journal.
func interruptedInventory(root string, expected map[string]bool) ([]os.DirEntry, error) {
	files, err := listInventory(root, len(expected)+1)
	if err != nil {
		return nil, err
	}
	var retainedJournal bool
	signed := make([]os.DirEntry, 0, len(expected))
	for _, file := range files {
		switch {
		case expected[file.Name()]:
			signed = append(signed, file)
		case file.Name() == "audit.pending" && file.Type().IsRegular():
			retainedJournal = true
		default:
			return nil, errors.New("case has an unexpected file outside the signed inventory")
		}
	}
	if !retainedJournal || len(signed) != len(expected) {
		return nil, errors.New("case must contain its complete signed inventory and one working journal")
	}
	return signed, nil
}
