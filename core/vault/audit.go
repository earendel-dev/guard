package vault

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/earendel-dev/guard/core/audit"
)

func journalKey(key []byte, caseID string) []byte {
	mac := hmac.New(sha256.New, key)
	// Stable format domain: changing the product name must not change journal keys.
	mac.Write([]byte("PressGuard/audit-journal/v1\x00" + caseID))
	return mac.Sum(nil)
}

// NewAuditLog derives a journal-only key without exposing case encryption keys.
func (v *Vault) NewAuditLog() (*audit.Log, error) {
	if v.sealed {
		return nil, errors.New("case already finalized")
	}
	key := journalKey(v.key, v.ID)
	defer clear(key)
	return audit.NewEncrypted(filepath.Join(v.Root, "audit.pending"), key, v.ID)
}

// InspectPendingAudit uses the separate owner key to read an interrupted journal.
// It neither finalizes the unsigned case nor treats a valid prefix as complete.
func InspectPendingAudit(root, keyPath string) (audit.PendingInspection, error) {
	key, err := readOwnerEncryptionKey(keyPath)
	if err != nil {
		return audit.PendingInspection{}, err
	}
	defer clear(key)
	return inspectPendingAudit(root, key)
}

func readOwnerEncryptionKey(path string) ([]byte, error) {
	raw, err := readBounded(path, 4096)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var material struct {
		Encryption string `json:"encryption"`
	}
	if err = json.Unmarshal(raw, &material); err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(material.Encryption)
	if err != nil || len(key) != 32 {
		clear(key)
		return nil, errors.New("invalid owner encryption key")
	}
	return key, nil
}

func inspectPendingAudit(root string, key []byte) (audit.PendingInspection, error) {
	var inspection audit.PendingInspection
	root, err := filepath.Abs(root)
	if err != nil {
		return inspection, err
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return inspection, errors.New("invalid incomplete case directory")
	}
	caseID := filepath.Base(root)
	derived := journalKey(key, caseID)
	defer clear(derived)
	// An interrupted finalization can leave a manifest beside the working journal.
	// This path authenticates only the journal. Complete verification still rejects
	// an unlisted working journal and checks the signed manifest separately.
	return audit.InspectEncrypted(filepath.Join(root, "audit.pending"), derived, caseID)
}
