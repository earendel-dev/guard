package acquisition

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/earendel-dev/guard/core/vault"
)

func TestIOSFolderCaptureRejectsLinksAndCancellation(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "outside")
	if err := os.WriteFile(outside, []byte("not part of the selected input"), 0600); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(filepath.Join(dir, "cases"), filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if b, _, _, err := CaptureIOSBackupFolder(ctx, source, v); !errors.Is(err, context.Canceled) || b.Complete {
		t.Fatal("cancelled operation captured a folder", b, err)
	}
	if err := os.Symlink(outside, filepath.Join(source, "linked")); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if b, _, _, err := CaptureIOSBackupFolder(t.Context(), source, v); err == nil || b.Complete || len(v.Entries) != 0 {
		t.Fatal("a link or output chunk was accepted", b, err)
	}
}

func TestOpaqueBackupCaptureBeyondPreviousZIPLimit(t *testing.T) {
	if os.Getenv("GUARD_REQUIRE_LARGE_BACKUP") != "1" {
		t.Skip("explicit 161 MiB streaming fixture")
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "synthetic.age")
	f, err := os.OpenFile(source, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	block := bytes.Repeat([]byte{0x33}, 1<<20)
	h := sha256.New()
	for i := 0; i < 161; i++ {
		if _, err = f.Write(block); err != nil {
			t.Fatal(err)
		}
		h.Write(block)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(source)
	v, err := vault.New(filepath.Join(dir, "cases"), filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := CaptureBackup(context.Background(), source, "ANDROID_BACKUP", v)
	if err != nil || !b.Complete || b.Size != 161<<20 || len(b.Chunks) != 21 || b.SHA256 != hex.EncodeToString(h.Sum(nil)) {
		t.Fatal(b, err)
	}
	after, _ := os.Stat(source)
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) || before.Size() != after.Size() {
		t.Fatal("source changed")
	}
}

func TestOpaqueBackupCaptureRejectsLinksDirectoriesAndCancellation(t *testing.T) {
	dir := t.TempDir()
	v, err := vault.New(filepath.Join(dir, "cases"), filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = CaptureBackup(context.Background(), dir, "OPAQUE_BACKUP", v); err == nil {
		t.Fatal("directory accepted")
	}
	source := filepath.Join(dir, "source.bin")
	os.WriteFile(source, []byte("synthetic password encrypted bytes"), 0600)
	link := filepath.Join(dir, "link.bin")
	if err = os.Symlink(source, link); err == nil {
		if _, err = CaptureBackup(context.Background(), link, "OPAQUE_BACKUP", v); err == nil {
			t.Fatal("link accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = CaptureBackup(ctx, source, "OPAQUE_BACKUP", v); err == nil {
		t.Fatal("cancelled capture accepted")
	}
	b, err := CaptureBackup(context.Background(), source, "IOS_BACKUP", v)
	if err != nil || !b.Complete || b.ContentAssessment != "NOT_ANALYZED" {
		t.Fatal(b, err)
	}
}
