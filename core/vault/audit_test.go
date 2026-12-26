package vault

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestJournalKeyRemainsCompatibleAcrossProductRename(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	// Independently computed from the original format domain and synthetic input.
	if got := hex.EncodeToString(journalKey(key, "synthetic-case")); got != "410a4239d80efd178d03df364f7855f47dca44469edcf035e090aa950d94a7a7" {
		t.Fatal("legacy journal derivation changed")
	}
}

func TestInterruptedJournalOwnerInspectionAndFinalizedCompatibility(t *testing.T) {
	root := t.TempDir()
	v, err := New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(root, "keys", v.ID+".key")
	log, err := v.NewAuditLog()
	if err != nil {
		t.Fatal(err)
	}
	if err = log.Append("private-metadata-marker", "interrupted original", "STARTED"); err != nil {
		t.Fatal(err)
	}
	log.Close()
	path := filepath.Join(v.Root, "audit.pending")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(before, []byte("private-metadata-marker")) {
		t.Fatal("journal plaintext on disk")
	}
	inspection, err := InspectPendingAudit(v.Root, keyPath)
	if err != nil || inspection.Complete || inspection.CaseID != v.ID || len(inspection.Events) != 1 {
		t.Fatal(inspection, err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("inspection modified original journal")
	}
	other, err := New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = InspectPendingAudit(v.Root, filepath.Join(root, "keys", other.ID+".key")); err == nil {
		t.Fatal("wrong owner accepted")
	}
	plain, err := log.ReadVerified()
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Put("audit.jsonl", plain); err != nil {
		t.Fatal(err)
	}
	if _, err = v.Finalize(); err != nil {
		t.Fatal(err)
	}
	// A crash can leave a signed manifest and the still-present working journal.
	// The pending view authenticates the journal and complete open still fails.
	inspection, err = InspectPendingAudit(v.Root, keyPath)
	if err != nil || inspection.Complete || len(inspection.Events) != 1 {
		t.Fatal("working journal unavailable after interrupted cleanup", inspection, err)
	}
	if _, err = Open(v.Root, keyPath); err == nil {
		t.Fatal("completed view accepted extra working journal")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	opened, err := Open(v.Root, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := opened.ReadVerified("audit.jsonl")
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal("finalized audit changed", err)
	}
	if _, err = InspectPendingAudit(v.Root, keyPath); err == nil {
		t.Fatal("finalized case represented as pending")
	}
	if _, err = v.NewAuditLog(); err == nil {
		t.Fatal("finalized case reopened for logging")
	}
}
