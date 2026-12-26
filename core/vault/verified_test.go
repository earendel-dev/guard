package vault

import (
	"archive/zip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthenticatedInventoryAlsoBindsPlaintextDigest(t *testing.T) {
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	v, err := New(filepath.Join(root, "cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Put("audit.jsonl", []byte("synthetic data")); err != nil {
		t.Fatal(err)
	}
	if _, err = v.ReadVerified("not-in-inventory"); err == nil {
		t.Fatal("unregistered plaintext accepted")
	}
	// A publisher-signed inventory can still contain an incorrect plaintext digest; consumers must check it.
	v.Entries[0].SHA256 = strings.Repeat("f", 64)
	if _, err = v.Finalize(); err != nil {
		t.Fatal(err)
	}
	opened, err := Open(v.Root, filepath.Join(keys, v.ID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = opened.ReadVerified("audit.jsonl"); err == nil {
		t.Fatal("authenticated cipher silently bypassed declared plaintext hash")
	}
}

func TestPinnedExportAndCancelledVerification(t *testing.T) {
	root := t.TempDir()
	v, err := New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	v.Put("audit.jsonl", []byte("audit fixture"))
	v.Put("original.bin", []byte("preserve this"))
	m, err := v.Finalize()
	if err != nil {
		t.Fatal(err)
	}
	if v.ManifestSignature() != m.Signature {
		t.Fatal("inventory identity not retained")
	}
	rejected := filepath.Join(root, "rejected.zip")
	if err = ExportPinned(v.Root, rejected, "different-case", m.Signature); err == nil {
		t.Fatal("different selected case accepted")
	}
	if _, err = os.Lstat(rejected); !os.IsNotExist(err) {
		t.Fatal("rejected export created an archive", err)
	}
	path := filepath.Join(root, "complete.zip")
	if err = ExportPinned(v.Root, path, v.ID, m.Signature); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	if len(archive.File) != 3 {
		t.Fatal("filtered export omitted originals")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = VerifyContext(ctx, v.Root); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err = ExportPinnedContext(ctx, v.Root, filepath.Join(root, "cancelled.zip"), v.ID, m.Signature); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

type exportTestContext struct {
	context.Context
	check func() error
}

func (c exportTestContext) Err() error { return c.check() }

func TestExportPublishesOnlyCompleteArchiveAndDoesNotOverwrite(t *testing.T) {
	dir := t.TempDir()
	v, err := New(filepath.Join(dir, "cases"), filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Put("artifact", []byte("test original")); err != nil {
		t.Fatal(err)
	}
	m, err := v.Finalize()
	if err != nil {
		t.Fatal(err)
	}
	staged := func() []string {
		t.Helper()
		paths, err := filepath.Glob(filepath.Join(dir, ".guard-export-*.partial"))
		if err != nil {
			t.Fatal(err)
		}
		return paths
	}
	destination := filepath.Join(dir, "case.zip")
	interrupted := exportTestContext{Context: t.Context(), check: func() error {
		if len(staged()) != 0 {
			return context.Canceled
		}
		return nil
	}}
	if err = ExportPinnedContext(interrupted, v.Root, destination, v.ID, m.Signature); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected interrupted export: %v", err)
	}
	if _, err = os.Lstat(destination); !os.IsNotExist(err) || len(staged()) != 0 {
		t.Fatal("interrupted export left an output or staging file", err)
	}

	var competingWrite bool
	conflict := exportTestContext{Context: t.Context(), check: func() error {
		if !competingWrite && len(staged()) != 0 {
			if err := os.WriteFile(destination, []byte("other export"), 0600); err != nil {
				t.Fatal(err)
			}
			competingWrite = true
		}
		return nil
	}}
	if err = ExportPinnedContext(conflict, v.Root, destination, v.ID, m.Signature); err == nil || !competingWrite || len(staged()) != 0 {
		t.Fatal("competing destination did not prevent publication", err)
	}
	data, err := os.ReadFile(destination)
	if err != nil || string(data) != "other export" {
		t.Fatal("competing destination was overwritten", err)
	}
	if err = ExportPinned(v.Root, filepath.Join(v.Root, "in-case.zip"), v.ID, m.Signature); err == nil {
		t.Fatal("export changed an existing case directory")
	}
	if _, err = Verify(v.Root); err != nil {
		t.Fatalf("source case changed: %v", err)
	}
}
