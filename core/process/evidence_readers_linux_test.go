//go:build linux && amd64

package process

import (
	"io"
	"os"
	"testing"
)

func TestEvidenceMountIndependentReaders(t *testing.T) {
	const content = "sealed evidence"
	archive, err := NewEvidenceArchive(t.Context(), func(w io.Writer) error {
		_, err := io.WriteString(w, content)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	var files []*os.File
	var args []string
	for range 3 {
		if err := mountEvidence(archive, "/evidence/test", &args, &files); err != nil {
			t.Fatal(err)
		}
		defer files[len(files)-1].Close()
	}
	for _, f := range files {
		data, err := io.ReadAll(f)
		if err != nil || string(data) != content {
			t.Fatalf("shared or truncated snapshot: %d bytes, %v", len(data), err)
		}
	}
}
