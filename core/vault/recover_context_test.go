package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestCompleteRecoveryProtectsSourceKeysAndPreservesReceipt(t *testing.T) {
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	v, err := New(filepath.Join(root, "cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"original.bin", "source.manifest.json"} {
		if err = v.Put(name, []byte{0, 255, 1}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = v.Finalize(); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(keys, v.ID+".key")
	other, e := New(filepath.Join(root, "other-cases"), keys)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = other.Finalize(); e != nil {
		t.Fatal(e)
	}
	if _, e = RecoverContext(context.Background(), v.Root, key, filepath.Join(other.Root, "nested")); e == nil {
		t.Fatal("modified another finalized case")
	}
	if _, e = Verify(other.Root); e != nil {
		t.Fatal(e)
	}
	for _, dest := range []string{filepath.Join(v.Root, "nested"), filepath.Join(keys, "leaked")} {
		if _, err = RecoverContext(context.Background(), v.Root, key, dest); err == nil {
			t.Fatal("protected storage modified")
		}
		if _, err = Verify(v.Root); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dest := filepath.Join(root, "cancelled")
	if _, err = RecoverContext(ctx, v.Root, key, dest); err == nil {
		t.Fatal("cancel accepted")
	}
	if _, err = os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("cancel created output")
	}
	dest = filepath.Join(root, "complete")
	receipt, err := RecoverContext(context.Background(), v.Root, key, dest)
	if err != nil || receipt.Status != "COMPLETE" || receipt.Artifacts != 2 || receipt.Bytes != 6 {
		t.Fatal(receipt, err)
	}
	for _, entry := range v.Entries {
		raw, e := os.ReadFile(filepath.Join(dest, entry.Name))
		if e != nil || hash(raw) != entry.SHA256 {
			t.Fatal("original bytes missing", e)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dest, ".guard-recovery.json"))
	var saved RecoveryReceipt
	if err != nil || json.Unmarshal(raw, &saved) != nil || saved.ManifestSHA256 != receipt.ManifestSHA256 {
		t.Fatal("completion receipt mismatch", err)
	}
	if _, err = RecoverContext(context.Background(), v.Root, key, dest); err == nil {
		t.Fatal("overwrote existing directory")
	}
	if _, err = os.Stat(filepath.Join(dest, v.ID+".key")); !os.IsNotExist(err) {
		t.Fatal("owner key copied")
	}
}

func TestRecoveryBeyondFormerVolumeBudget(t *testing.T) {
	if os.Getenv("GUARD_REQUIRE_WIDE_RECOVERY_FIXTURE") != "1" {
		t.Skip("requires synthetic encrypted and recovered files over 512 MiB")
	}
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
	if err = log.Append("test", "synthetic volume recovery", "STARTED"); err != nil {
		t.Fatal(err)
	}
	if err = log.Close(); err != nil {
		t.Fatal(err)
	}
	buff := make([]byte, maxArtifactBytes)
	const count = 17
	for i := range count {
		buff[0] = byte(i)
		buff[len(buff)-1] = byte(i + count)
		if err = v.Put(fmt.Sprintf("original-%02d.bin", i), buff); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(keys, v.ID+".key")
	pendingDir := filepath.Join(root, "pending")
	pending, err := RecoverPending(t.Context(), v.Root, key, pendingDir, true)
	if err != nil || pending.Complete || pending.Status != "UNFINALIZED" || len(pending.Recovered) != count || len(pending.Unreadable) != 0 {
		t.Fatal("interrupted case recovery changed scope", pending.Status, err)
	}
	if err = os.Remove(filepath.Join(v.Root, "audit.pending")); err != nil {
		t.Fatal(err)
	}
	if _, err = v.Finalize(); err != nil {
		t.Fatal(err)
	}
	signedDir := filepath.Join(root, "signed")
	signed, err := RecoverContext(t.Context(), v.Root, key, signedDir)
	if err != nil || signed.Status != "COMPLETE" || signed.Artifacts != count || signed.Bytes != count*maxArtifactBytes {
		t.Fatal("larger signed recovery incomplete", signed, err)
	}
	for _, entry := range v.Entries {
		for _, directory := range []string{filepath.Join(pendingDir, "artifacts"), signedDir} {
			raw, err := os.ReadFile(filepath.Join(directory, entry.Name))
			if err != nil || hash(raw) != entry.SHA256 {
				t.Fatalf("wrong recovered bytes for %s: %v", entry.Name, err)
			}
		}
	}
}
