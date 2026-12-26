package vault

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

type PendingRecoveryReceipt struct {
	Schema              int      `json:"schema"`
	CaseID              string   `json:"case_id"`
	Status              string   `json:"status"`
	Complete            bool     `json:"complete"`
	JournalSHA256       string   `json:"journal_sha256"`
	JournalTailStatus   string   `json:"journal_tail_status"`
	AuthenticatedEvents int      `json:"authenticated_events"`
	Recovered           []Entry  `json:"recovered"`
	Unreadable          []string `json:"unreadable"`
	IgnoredEntries      int      `json:"ignored_entries"`
}

// RecoverPending copies individually authenticated plaintext from an interrupted
// case. The working journal binds the owner key to the case but supplies no
// completeness proof. Only the new directory is written.
func RecoverPending(ctx context.Context, root, keyPath, destination string, consent bool) (PendingRecoveryReceipt, error) {
	var receipt PendingRecoveryReceipt
	if !consent || root == "" || keyPath == "" || destination == "" {
		return receipt, errors.New("interrupted case, owner key, new destination and plaintext recovery consent required")
	}
	if err := ctx.Err(); err != nil {
		return receipt, err
	}
	root, keyPath, destination, err := checkedRecoveryPaths(root, keyPath, destination)
	if err != nil {
		return receipt, err
	}
	artifacts := filepath.Join(destination, "artifacts")
	receipt, err = readPendingArtifacts(ctx, root, keyPath, func(total uint64, count int) error {
		if err := checkRecoverySpace(destination, total, count); err != nil {
			return err
		}
		if err := os.Mkdir(destination, 0700); err != nil {
			return err
		}
		if err := restrictDirectory(destination); err != nil {
			return err
		}
		return os.Mkdir(artifacts, 0700)
	}, func(entry Entry, plain []byte) error {
		return exclusiveWrite(filepath.Join(artifacts, entry.Name), plain)
	})
	if err != nil {
		return receipt, err
	}
	encoded, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return receipt, err
	}
	err = exclusiveWrite(filepath.Join(destination, ".guard-pending-recovery.json"), encoded)
	return receipt, err
}

func readPendingArtifacts(ctx context.Context, root, keyPath string, prepare func(uint64, int) error, preserve func(Entry, []byte) error) (PendingRecoveryReceipt, error) {
	var receipt PendingRecoveryReceipt
	key, err := readOwnerEncryptionKey(keyPath)
	if err != nil {
		return receipt, err
	}
	defer clear(key)
	journal, err := inspectPendingAudit(root, key)
	if err != nil {
		return receipt, err
	}
	receipt = PendingRecoveryReceipt{
		Schema: 1, CaseID: journal.CaseID, Status: "UNFINALIZED",
		JournalSHA256: journal.CiphertextSHA256, JournalTailStatus: journal.TailStatus,
		AuthenticatedEvents: len(journal.Events), Recovered: []Entry{}, Unreadable: []string{},
	}
	v := &Vault{Root: root, ID: receipt.CaseID, key: key}
	files, err := listInventory(root, maxInventoryEntries)
	if err != nil {
		return receipt, err
	}

	sizes := make(map[string]int64)
	var names []string
	nameCounts := make(map[string]int)
	for _, file := range files {
		if err = ctx.Err(); err != nil {
			return receipt, err
		}
		if file.Name() == "audit.pending" || file.Name() == "manifest.json" {
			continue
		}
		name, sealed := strings.CutSuffix(file.Name(), ".sealed")
		if !sealed || !safeName(name) || strings.HasSuffix(name, ".") {
			receipt.IgnoredEntries++
			continue
		}
		names = append(names, name)
		nameCounts[strings.ToLower(name)]++
		info, statErr := file.Info()
		if statErr != nil || !info.Mode().IsRegular() || info.Size() < 28 || info.Size() > maxArtifactBytes+28 {
			continue
		}
		sizes[name] = info.Size()
	}
	var total uint64
	for name, size := range sizes {
		if nameCounts[strings.ToLower(name)] == 1 {
			total += uint64(size)
		}
	}
	if err = ctx.Err(); err != nil {
		return receipt, err
	}
	if err = prepare(total, len(sizes)); err != nil {
		return receipt, err
	}
	for _, name := range names {
		if err = ctx.Err(); err != nil {
			return receipt, err
		}
		size := sizes[name]
		if size == 0 || nameCounts[strings.ToLower(name)] != 1 {
			receipt.Unreadable = append(receipt.Unreadable, name)
			continue
		}
		ciphertext, readErr := readBounded(filepath.Join(root, name+".sealed"), size)
		if readErr != nil || int64(len(ciphertext)) != size {
			receipt.Unreadable = append(receipt.Unreadable, name)
			continue
		}
		plaintext, decryptErr := v.decryptArtifact(name, ciphertext)
		if decryptErr != nil {
			receipt.Unreadable = append(receipt.Unreadable, name)
			continue
		}
		entry := Entry{Name: name, Size: len(plaintext), SHA256: hash(plaintext), SealedSHA256: hash(ciphertext)}
		err = preserve(entry, plaintext)
		clear(plaintext)
		if err != nil {
			return receipt, err
		}
		receipt.Recovered = append(receipt.Recovered, entry)
	}
	end, err := inspectPendingAudit(root, key)
	if err != nil || end.CiphertextSHA256 != receipt.JournalSHA256 {
		return receipt, errors.New("working journal changed during recovery")
	}
	return receipt, ctx.Err()
}

// OpenInterruptedScan returns a read-only index of individually authenticated
// inputs. It cannot finalize or append to the original. No manifest signature
// is implied by a complete sequence of working journal frames.
func OpenInterruptedScan(ctx context.Context, root, keyPath string) (*Vault, error) {
	if root == "" || keyPath == "" {
		return nil, errors.New("an interrupted case and owner key are required")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	absent := func() bool { _, err := os.Lstat(filepath.Join(root, "manifest.json")); return os.IsNotExist(err) }
	if !absent() {
		return nil, errors.New("signed cases require full verification")
	}
	key, err := readOwnerEncryptionKey(keyPath)
	if err != nil {
		return nil, err
	}
	receipt, err := readPendingArtifacts(ctx, root, keyPath, func(uint64, int) error { return nil }, func(Entry, []byte) error { return nil })
	if err != nil || !absent() || len(receipt.Unreadable) > 0 || receipt.IgnoredEntries != 0 {
		clear(key)
		return nil, errors.Join(err, errors.New("interrupted file inventory is incomplete or changed"))
	}
	v := &Vault{ID: receipt.CaseID, Root: root, key: key, sealed: true, Entries: receipt.Recovered}
	v.indexEntries()
	if _, err = v.ReadVerified("native.resume.json"); err != nil {
		clear(key)
		return nil, errors.New("no authenticated file scan checkpoint")
	}
	return v, nil
}
