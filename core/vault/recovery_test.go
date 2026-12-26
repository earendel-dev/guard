package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestOwnerRecovery verifies exact originals can be recovered and wrong owner keys fail.
func TestOwnerRecovery(t *testing.T) {
	root := t.TempDir()
	keyRoot := filepath.Join(root, "keys")
	v, e := New(filepath.Join(root, "cases"), keyRoot)
	if e != nil {
		t.Fatal(e)
	}
	original := []byte("original evidence\x00\xff")
	if e = v.Put("original.bin", original); e != nil {
		t.Fatal(e)
	}
	v.Finalize()
	keyPath := filepath.Join(keyRoot, v.ID+".key")
	destination := filepath.Join(root, "recovered")
	if e = Recover(v.Root, keyPath, destination); e != nil {
		t.Fatal(e)
	}
	recovered, e := os.ReadFile(filepath.Join(destination, "original.bin"))
	if e != nil || !bytes.Equal(recovered, original) {
		t.Fatal("recovery mismatch")
	}
	if e = Recover(v.Root, keyPath, destination); e == nil {
		t.Fatal("overwrote recovery directory")
	}
	other, e := New(filepath.Join(root, "other"), keyRoot)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Open(v.Root, filepath.Join(keyRoot, other.ID+".key")); e == nil {
		t.Fatal("wrong owner key accepted")
	}
}
