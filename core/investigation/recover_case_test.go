package investigation

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryConsentAndConfiguredStorageProtection(t *testing.T) {
	v, key := logCase(t, false)
	root := t.TempDir()
	s := New(Config{EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")})
	s.tamperBlocked = true
	for _, destination := range []string{filepath.Join(root, "cases", "plaintext"), filepath.Join(root, "keys", "plaintext")} {
		if _, err := s.RecoverCase(context.Background(), v.Root, key, destination, true); err == nil {
			t.Fatal("plaintext entered configured protected storage")
		}
	}
	destination := filepath.Join(root, "recovered")
	if _, err := s.RecoverCase(context.Background(), v.Root, key, destination, false); err == nil {
		t.Fatal("consent omitted")
	}
	if _, err := os.Stat(destination); !os.IsNotExist(err) {
		t.Fatal("refusal created output")
	}
	receipt, err := s.RecoverCase(context.Background(), v.Root, key, destination, true)
	if err != nil || receipt.Status != "COMPLETE" || !s.tamperBlocked {
		t.Fatal(receipt, err)
	}
}
