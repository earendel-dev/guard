package vault

import (
	"context"
	"errors"
	"fmt"

	"github.com/earendel-dev/guard/core/storage"
)

// CaseCopyReceipt contains no key bytes. Case and key stay in separate new directories.
type CaseCopyReceipt struct {
	Schema             int                 `json:"schema"`
	Status             string              `json:"status"`
	CaseID             string              `json:"case_id"`
	CaseDirectory      string              `json:"case_directory"`
	KeyDirectory       string              `json:"key_directory"`
	Artifacts          int                 `json:"artifacts"`
	Bytes              int64               `json:"ciphertext_bytes"`
	ManifestSHA256     string              `json:"manifest_sha256"`
	Signature          string              `json:"manifest_signature"`
	SigningFingerprint string              `json:"signing_fingerprint"`
	KeySHA256          string              `json:"owner_key_sha256"`
	CaseStorage        storage.Observation `json:"case_storage"`
	KeyStorage         storage.Observation `json:"key_storage"`
}

// SaveCaseCopy preserves originals and authenticates read-back ciphertext and plaintext.
// It never exports plaintext evidence. The key backup needs separate explicit consent.
func SaveCaseCopy(ctx context.Context, source, key, caseParent, keyParent string, consent bool) (receipt CaseCopyReceipt, result error) {
	receipt = CaseCopyReceipt{Schema: 1, Status: "INCOMPLETE"}
	if !consent {
		return receipt, errors.New("explicit separate owner-key backup consent required")
	}
	if err := ctx.Err(); err != nil {
		return receipt, err
	}
	defer func() {
		if result != nil {
			receipt.Status = "INCOMPLETE"
			if receipt.CaseDirectory != "" {
				result = fmt.Errorf("verified copy incomplete; inspect %s and %s for retained partial files: %w", receipt.CaseDirectory, receipt.KeyDirectory, result)
			}
		}
	}()
	return saveCaseCopy(ctx, source, key, caseParent, keyParent)
}

// VerifyCaseCopy reopens the saved pair; no marker alone establishes consistency.
func VerifyCaseCopy(ctx context.Context, caseDirectory, keyDirectory string) (CaseCopyReceipt, error) {
	return verifyCaseCopy(ctx, caseDirectory, keyDirectory)
}
