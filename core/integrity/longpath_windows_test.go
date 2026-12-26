//go:build windows

package integrity

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckedReaderSupportsLongWindowsPaths(t *testing.T) {
	root := t.TempDir()
	for len(root) < 290 {
		root = filepath.Join(root, strings.Repeat("x", 24))
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "component")
	if err := os.WriteFile(path, []byte("long path original"), 0600); err != nil {
		t.Fatal(err)
	}
	if sample, err := SampleFile(context.Background(), path); err != nil || sample.Size != 18 {
		t.Fatal("long-path checked digest failed", sample, err)
	}
	if raw, err := ReadFileBounded(path, 64); err != nil || string(raw) != "long path original" {
		t.Fatal("long-path checked read failed", err)
	}
}
