//go:build linux

package integrity

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPrivatePermissionsAreIdempotentAndStillRestrictBroadModes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "private.bin")
	if err := os.WriteFile(file, []byte("private synthetic bytes"), 0644); err != nil {
		t.Fatal(err)
	}
	// Set the starting modes explicitly inside the temporary test directory.
	// A restrictive umask could otherwise make both restrictions no-ops.
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if err := RestrictDirectory(dir); err != nil {
		t.Fatal(err)
	}
	if err := RestrictFile(file); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path     string
		mode     os.FileMode
		restrict func(string) error
	}{{dir, 0700, RestrictDirectory}, {file, 0600, RestrictFile}} {
		var before, after unix.Stat_t
		if err := unix.Stat(tc.path, &before); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 5; i++ {
			if err := tc.restrict(tc.path); err != nil {
				t.Fatal(err)
			}
		}
		if err := unix.Stat(tc.path, &after); err != nil {
			t.Fatal(err)
		}
		info, _ := os.Stat(tc.path)
		if info.Mode().Perm() != tc.mode || before.Ctim != after.Ctim {
			t.Fatal("private reopen rewrote metadata", tc.path)
		}
	}
}

func TestPrivatePermissionsRejectLinksWrongTypesAndFIFO(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("synthetic target"), 0644); err != nil {
		t.Fatal(err)
	}
	// The unchanged target must start with the mode asserted below, even under umask 077.
	if err := os.Chmod(target, 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := RestrictFile(link); err == nil {
		t.Fatal("symlink file target accepted")
	}
	dirlink := filepath.Join(dir, "dirlink")
	if err := os.Symlink(dir, dirlink); err != nil {
		t.Fatal(err)
	}
	if err := RestrictDirectory(dirlink); err == nil {
		t.Fatal("symlink directory target accepted")
	}
	if err := RestrictDirectory(target); err == nil {
		t.Fatal("regular file as directory accepted")
	}
	if err := RestrictFile(dir); err == nil {
		t.Fatal("directory as regular file accepted")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if err := RestrictFile(fifo); err == nil {
		t.Fatal("FIFO accepted")
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0644 {
		t.Fatal("link rejection changed original target permissions", err)
	}
}
