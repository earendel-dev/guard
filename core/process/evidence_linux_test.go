//go:build linux && amd64

package process

import (
	"context"
	"io"
	"testing"
)

func TestEvidenceSnapshotIsSealed(t *testing.T) {
	archive, err := NewEvidenceArchive(context.Background(), func(w io.Writer) error { _, err := w.Write([]byte("fixture")); return err })
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	if len(archive.SHA256()) != 64 || archive.Size() != 7 {
		t.Fatal("incorrect snapshot provenance")
	}
	if _, err = archive.file.Write([]byte("modified")); err == nil {
		t.Fatal("sealed evidence snapshot writable")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if archive, err := NewEvidenceArchive(ctx, func(w io.Writer) error { _, err := w.Write([]byte("fixture")); return err }); err == nil {
		archive.Close()
		t.Fatal("cancelled snapshot created")
	}
}
