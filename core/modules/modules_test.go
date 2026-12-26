package modules

import (
	"context"
	"github.com/earendel-dev/guard/core/broker"
	"os"
	"path/filepath"
	"testing"
)

// TestProvenance rejects missing or changed module files before process creation.
func TestProvenance(t *testing.T) {
	if _, e := RunPosture(context.Background(), "relative", "", "relative", "", nil); e == nil {
		t.Fatal("missing provenance accepted")
	}
	root := t.TempDir()
	path := filepath.Join(root, "fixture")
	os.WriteFile(path, []byte("baseline"), 0600)
	hash, _ := broker.Digest(path)
	os.WriteFile(path, []byte("changed"), 0600)
	if _, e := RunPosture(context.Background(), path, hash, path, hash, map[string]string{}); e == nil {
		t.Fatal("changed module accepted")
	}
}
