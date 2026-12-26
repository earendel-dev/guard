package vault

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestRoundTrip verifies encryption, signatures, complete export and tamper rejection.
func TestRoundTrip(t *testing.T) {
	root := t.TempDir()
	v, e := New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if e != nil {
		t.Fatal(e)
	}
	plain := []byte("sensitive forensic artifact")
	if e = v.Put("device.txt", plain); e != nil {
		t.Fatal(e)
	}
	sealed, e := os.ReadFile(filepath.Join(v.Root, "device.txt.sealed"))
	if e != nil || bytes.Contains(sealed, plain) {
		t.Fatal("plaintext disclosure")
	}
	got, e := v.Read("device.txt")
	if e != nil || !bytes.Equal(got, plain) {
		t.Fatal(e)
	}
	if e = v.Put("device.txt", plain); e == nil {
		t.Fatal("overwrote evidence")
	}
	if _, e = v.Finalize(); e != nil {
		t.Fatal(e)
	}
	if _, e = Verify(v.Root); e != nil {
		t.Fatal(e)
	}
	archive := filepath.Join(root, "case.zip")
	if e = Export(v.Root, archive); e != nil {
		t.Fatal(e)
	}
	z, e := zip.OpenReader(archive)
	if e != nil {
		t.Fatal(e)
	}
	if len(z.File) != 2 {
		t.Fatal("incomplete export")
	}
	z.Close()
	if e = v.Put("extra", nil); e == nil {
		t.Fatal("modified finalized case")
	}
	sealed[len(sealed)-1] ^= 1
	os.WriteFile(filepath.Join(v.Root, "device.txt.sealed"), sealed, 0600)
	if _, e = Verify(v.Root); e == nil {
		t.Fatal("accepted modified evidence")
	}
	if _, e = v.Read("device.txt"); e == nil {
		t.Fatal("accepted modified GCM ciphertext")
	}
}

// TestTraversalAndInventory rejects ambiguous names, colocated keys and hidden files.
func TestTraversalAndInventory(t *testing.T) {
	root := t.TempDir()
	if _, e := New(root, filepath.Join(root, "keys")); e == nil {
		t.Fatal("colocated key accepted")
	}
	v, e := New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"../a", "a/b", "a\\b", "C:foo", ".hidden", "a\x00b", ""} {
		if e = v.Put(name, nil); e == nil {
			t.Fatal(name)
		}
	}
	if e = v.Put("ok.txt", []byte("test")); e != nil {
		t.Fatal(e)
	}
	v.Finalize()
	os.WriteFile(filepath.Join(v.Root, "untracked"), []byte("hidden"), 0600)
	if _, e = Verify(v.Root); e == nil {
		t.Fatal("untracked file accepted")
	}
}

// TestManifestTamper verifies signature enforcement and export refusal.
func TestManifestTamper(t *testing.T) {
	root := t.TempDir()
	v, e := New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if e != nil {
		t.Fatal(e)
	}
	v.Put("test", []byte("x"))
	v.Finalize()
	path := filepath.Join(v.Root, "manifest.json")
	data, _ := os.ReadFile(path)
	data = bytes.Replace(data, []byte(`"schema": 1`), []byte(`"schema": 2`), 1)
	os.WriteFile(path, data, 0600)
	if _, e = Verify(v.Root); e == nil {
		t.Fatal("tampered manifest accepted")
	}
	if e = Export(v.Root, filepath.Join(root, "bad.zip")); e == nil {
		t.Fatal("exported tampered case")
	}
}

// FuzzNames checks that accepted names cannot escape a case directory.
func FuzzNames(f *testing.F) {
	f.Add("../etc/passwd")
	f.Add("artifact.txt")
	f.Fuzz(func(t *testing.T, name string) {
		if safeName(name) && (filepath.Base(name) != name || name == "." || name == "..") {
			t.Fatal("unsafe accepted name")
		}
	})
}
