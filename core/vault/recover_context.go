package vault

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/earendel-dev/guard/core/storage"
)

type RecoveryReceipt struct {
	Schema         int    `json:"schema"`
	CaseID         string `json:"case_id"`
	Status         string `json:"status"`
	Artifacts      int    `json:"artifacts"`
	Bytes          int64  `json:"bytes"`
	ManifestSHA256 string `json:"original_manifest_sha256"`
}

// RecoverContext preserves the complete authenticated plaintext inventory in a
// new owner-private directory. Only a final receipt establishes completion.
func RecoverContext(ctx context.Context, root, key, destination string) (RecoveryReceipt, error) {
	receipt := RecoveryReceipt{Schema: 1, Status: "INCOMPLETE"}
	if err := ctx.Err(); err != nil {
		return receipt, err
	}
	canonical, key, destination, err := checkedRecoveryPaths(root, key, destination)
	if err != nil {
		return receipt, err
	}
	v, err := OpenContext(ctx, canonical, key)
	if err != nil {
		return receipt, err
	}
	receipt.CaseID = v.ID
	manifest, err := readBounded(filepath.Join(canonical, "manifest.json"), MaxManifestBytes)
	if err != nil {
		return receipt, err
	}
	var original Manifest
	if json.Unmarshal(manifest, &original) != nil || original.Signature != v.ManifestSignature() {
		return receipt, errors.New("source manifest changed")
	}
	var total uint64
	for _, entry := range v.Entries {
		total += uint64(entry.Size)
	}
	if err = ctx.Err(); err != nil {
		return receipt, err
	}
	if err = checkRecoverySpace(destination, total, len(v.Entries)); err != nil {
		return receipt, err
	}
	if err = os.Mkdir(destination, 0700); err != nil {
		return receipt, err
	}
	if err = restrictDirectory(destination); err != nil {
		return receipt, err
	}
	for _, entry := range v.Entries {
		if err = ctx.Err(); err != nil {
			return receipt, err
		}
		raw, e := v.ReadVerified(entry.Name)
		if e != nil {
			return receipt, e
		}
		if err = exclusiveWrite(filepath.Join(destination, entry.Name), raw); err != nil {
			clear(raw)
			return receipt, err
		}
		receipt.Artifacts++
		receipt.Bytes += int64(len(raw))
		clear(raw)
	}
	final, err := VerifyContext(ctx, canonical)
	if err != nil {
		return receipt, err
	}
	if final.Signature != v.ManifestSignature() {
		return receipt, errors.New("source changed during recovery")
	}
	if err = exclusiveWrite(filepath.Join(destination, ".guard-original-manifest.json"), manifest); err != nil {
		return receipt, err
	}
	receipt.ManifestSHA256 = hash(manifest)
	receipt.Status = "COMPLETE"
	encoded, _ := json.MarshalIndent(receipt, "", "  ")
	if err = ctx.Err(); err != nil {
		receipt.Status = "INCOMPLETE"
		return receipt, err
	}
	if err = exclusiveWrite(filepath.Join(destination, ".guard-recovery.json"), encoded); err != nil {
		receipt.Status = "INCOMPLETE"
		return receipt, err
	}
	return receipt, nil
}

// Both recovery workflows write one artifact at a time. Check the selected
// volume before creating plaintext output and allow room for receipts and file
// allocation overhead. A later storage failure cannot publish a completion receipt.
func checkRecoverySpace(destination string, bytes uint64, files int) error {
	available, err := storage.AvailableBytes(filepath.Dir(destination))
	if err != nil {
		return errors.New("space on the selected recovery volume could not be verified")
	}
	overhead := uint64(16<<20) + uint64(files)*4096
	if available < overhead || available-overhead < bytes {
		return errors.New("insufficient space on the selected volume for recovery")
	}
	return nil
}

// checkedRecoveryPaths keeps recovered material outside source and owner-key storage.
func checkedRecoveryPaths(root, key, destination string) (string, string, string, error) {
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", "", "", err
	}
	canonical, err = filepath.Abs(canonical)
	if err != nil {
		return "", "", "", err
	}
	key, err = filepath.EvalSymlinks(key)
	if err != nil {
		return "", "", "", err
	}
	key, err = filepath.Abs(key)
	if err != nil {
		return "", "", "", err
	}
	destination, err = filepath.Abs(destination)
	if err != nil {
		return "", "", "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(destination))
	if err != nil {
		return "", "", "", err
	}
	destination = filepath.Join(parent, filepath.Base(destination))
	if err = outsideExistingCase(parent); err != nil {
		return "", "", "", err
	}
	for _, protected := range []string{canonical, filepath.Dir(key)} {
		a, b := strings.ToLower(filepath.Clean(destination)), strings.ToLower(filepath.Clean(protected))
		if a == b || strings.HasPrefix(a, b+string(os.PathSeparator)) {
			return "", "", "", errors.New("recovery must stay outside source case and owner-key directory")
		}
	}
	return canonical, key, destination, nil
}

func outsideExistingCase(parent string) error {
	for ancestor := parent; ; ancestor = filepath.Dir(ancestor) {
		for _, marker := range []string{"manifest.json", "audit.pending"} {
			if _, err := os.Lstat(filepath.Join(ancestor, marker)); err == nil {
				return errors.New("destination must be outside existing case directories")
			} else if !os.IsNotExist(err) {
				return err
			}
		}
		if filepath.Dir(ancestor) == ancestor {
			return nil
		}
	}
}
