package vault

import (
	"context"
	"errors"
	"fmt"
)

type PendingEncryptedReceipt struct {
	PendingRecoveryReceipt
	Copies map[string]string `json:"encrypted_copies"`
}

// CopyPendingEvidence authenticates individual files and re-encrypts them under
// the destination key. The source journal still describes an unfinished case.
func CopyPendingEvidence(ctx context.Context, root, keyPath string, destination *Vault) (PendingEncryptedReceipt, error) {
	var result PendingEncryptedReceipt
	if root == "" || keyPath == "" || destination == nil || destination.sealed || len(destination.Entries) != 0 {
		return result, errors.New("an interrupted case, its owner key and an empty encrypted case are required")
	}
	root, keyPath, output, err := checkedRecoveryPaths(root, keyPath, destination.Root)
	if err != nil {
		return result, err
	}
	if output != destination.Root {
		return result, errors.New("encrypted recovery destination changed")
	}
	result.Copies = map[string]string{}
	result.PendingRecoveryReceipt, err = readPendingArtifacts(ctx, root, keyPath, func(total uint64, count int) error {
		// Reserve signed-report, audit and recovery-receipt entries.
		if count > maxInventoryEntries-8 {
			return errors.New("the interrupted source exceeds encrypted case inventory capacity")
		}
		return checkRecoverySpace(output, total, count)
	}, func(entry Entry, data []byte) error {
		name := fmt.Sprintf("recovered.%05d.bin", len(result.Copies)+1)
		if err := destination.Put(name, data); err != nil {
			return err
		}
		result.Copies[entry.Name] = name
		return nil
	})
	return result, err
}
