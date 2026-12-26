package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestRecoverPendingAuthenticatesOnlyAvailableArtifacts(t *testing.T) {
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	v, err := New(filepath.Join(root, "cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	log, err := v.NewAuditLog()
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Append("test", "interrupted acquisition", "STARTED"); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	original := []byte{1, 3, 0, 255}
	if err := v.Put("original.bin", original); err != nil {
		t.Fatal(err)
	}
	sealed, err := os.ReadFile(filepath.Join(v.Root, "original.bin.sealed"))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"renamed.bin.sealed": sealed,
		"torn.bin.sealed":    sealed[:len(sealed)-1],
		"unrelated.txt":      []byte("not sealed"),
	} {
		if err := os.WriteFile(filepath.Join(v.Root, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	journalPath := filepath.Join(v.Root, "audit.pending")
	journal, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	journal = append(journal, 1)
	if err = os.WriteFile(journalPath, journal, 0600); err != nil {
		t.Fatal(err)
	}

	key := filepath.Join(keys, v.ID+".key")
	other, err := New(filepath.Join(root, "cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(root, "output")
	for _, denied := range []struct {
		key, destination string
		consent          bool
	}{
		{key, destination, false},
		{filepath.Join(keys, other.ID+".key"), destination, true},
		{key, filepath.Join(v.Root, "output"), true},
		{key, filepath.Join(keys, "output"), true},
	} {
		if _, err := RecoverPending(t.Context(), v.Root, denied.key, denied.destination, denied.consent); err == nil {
			t.Fatal("unsafe recovery accepted")
		}
		if _, err := os.Lstat(denied.destination); !os.IsNotExist(err) {
			t.Fatal("unsafe recovery wrote files")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := RecoverPending(canceled, v.Root, key, destination, true); err != context.Canceled {
		t.Fatal("canceled recovery was not stopped", err)
	}

	receipt, err := RecoverPending(t.Context(), v.Root, key, destination, true)
	if err != nil || receipt.Complete || receipt.Status != "UNFINALIZED" || receipt.CaseID != v.ID ||
		receipt.JournalTailStatus != "TRUNCATED_OR_INVALID_TAIL" || receipt.AuthenticatedEvents != 1 ||
		receipt.JournalSHA256 != hash(journal) || receipt.IgnoredEntries != 1 ||
		!slices.Equal(receipt.Unreadable, []string{"renamed.bin", "torn.bin"}) ||
		!slices.Equal(receipt.Recovered, v.Entries) {
		t.Fatal("incorrect pending receipt", receipt, err)
	}
	files, err := os.ReadDir(filepath.Join(destination, "artifacts"))
	if err != nil || len(files) != 1 || files[0].Name() != "original.bin" {
		t.Fatal("unauthenticated data was written", files, err)
	}
	got, err := os.ReadFile(filepath.Join(destination, "artifacts", "original.bin"))
	if err != nil || !bytes.Equal(got, original) {
		t.Fatal("recovered original changed", err)
	}
	record, err := os.ReadFile(filepath.Join(destination, ".guard-pending-recovery.json"))
	var onDisk PendingRecoveryReceipt
	if err != nil || json.Unmarshal(record, &onDisk) != nil || onDisk.Complete ||
		!slices.Equal(onDisk.Recovered, receipt.Recovered) || onDisk.JournalSHA256 != receipt.JournalSHA256 {
		t.Fatal("missing unfinalized recovery record", err)
	}
	if _, err := Verify(destination); err == nil {
		t.Fatal("recovery presented as a signed case")
	}
	if _, err := RecoverPending(t.Context(), v.Root, key, destination, true); err == nil {
		t.Fatal("overwrote recovery files")
	}
	after, err := os.ReadFile(journalPath)
	if err != nil || !bytes.Equal(after, journal) {
		t.Fatal("source journal changed", err)
	}
	after, err = os.ReadFile(filepath.Join(v.Root, "original.bin.sealed"))
	if err != nil || !bytes.Equal(after, sealed) {
		t.Fatal("source ciphertext changed", err)
	}
}
