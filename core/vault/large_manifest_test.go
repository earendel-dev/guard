package vault

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLargeSignedCaseInventory(t *testing.T) {
	root := t.TempDir()
	v, err := New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	// Synthetic metadata runs through manifest signing and parsing without
	// allocating tens of thousands of physical evidence files for this test.
	const count = 17000
	for i := range count {
		digest := hash([]byte("synthetic"))
		v.Entries = append(v.Entries, Entry{
			Name:   fmt.Sprintf("%s-%05d.bin", strings.Repeat("x", 105), i),
			SHA256: digest, SealedSHA256: digest, Size: 1,
		})
	}
	m, err := v.Finalize()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(v.Root, "manifest.json"))
	if err != nil || info.Size() <= 4<<20 {
		t.Fatalf("test did not produce a large signed inventory: %v, %v", info, err)
	}
	id, signature, err := SignedCaseIdentity(v.Root)
	if err != nil || id != m.CaseID || signature != m.Signature {
		t.Fatalf("large manifest did not round-trip: %v", err)
	}
}
