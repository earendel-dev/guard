package integrity

import (
	"os"
	"path/filepath"
	"testing"
)

// TestBoundedComponents verifies the shared file boundary used by the broker, vault and updater.
func TestBoundedComponents(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "component")
	os.WriteFile(path, []byte("abc"), 0600)
	hash, e := Digest(path)
	if e != nil || hash != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal(hash, e)
	}
	data, e := ReadFileBounded(path, 3)
	if e != nil || string(data) != "abc" {
		t.Fatal(e)
	}
	for _, limit := range []int64{0, 2, 257 << 20} {
		if _, e = ReadFileBounded(path, limit); e == nil {
			t.Fatal("invalid limit accepted", limit)
		}
	}
	if _, e = ReadFileBounded(root, 1024); e == nil {
		t.Fatal("directory accepted")
	}
	if _, e = Digest(filepath.Join(root, "missing")); e == nil {
		t.Fatal("missing component accepted")
	}
}

// TestComponentLinks rejects a symlink instead of hashing or exporting its target.
func TestComponentLinks(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "original")
	os.WriteFile(target, []byte("fixture"), 0600)
	link := filepath.Join(root, "link")
	if e := os.Symlink(target, link); e != nil {
		t.Skip("OS does not permit fixture symlinks")
	}
	if _, e := Digest(link); e == nil {
		t.Fatal("link accepted")
	}
	if _, e := ReadFileBounded(link, 1024); e == nil {
		t.Fatal("link read accepted")
	}
}
