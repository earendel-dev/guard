package acquisition

import (
	"context"
	"github.com/earendel-dev/guard/core/vault"
	"os"
	"path/filepath"
	"testing"
)

func TestBackupExplicitAnalysisBoundRejectsBeforeArtifactWrite(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "oversized.img")
	if err := os.WriteFile(source, []byte("synthetic source"), 0600); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int64{-1, 1, vault.MaxBackupSize + 1} {
		result, err := CaptureBackupBounded(context.Background(), source, "OPAQUE_BACKUP", v, limit)
		if err == nil || result.Complete || len(v.Entries) != 0 {
			t.Fatal("refused input was consumed", result, err)
		}
	}
}
