package investigation

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

const encryptedIOSInventory = "ios.encrypted-import.json"

// ImportIOSBackupWithPassword attempts one unlock of a saved, owner-authorized
// backup. The password and derived key are never part of the case or audit log.
func ImportIOSBackupWithPassword(ctx context.Context, c Config, source string, consent bool, password []byte) (*model.Report, string, error) {
	if len(password) == 0 || len(password) > 1024 {
		return nil, "", errors.New("an iOS backup password of at most 1024 bytes is required")
	}
	return importSavedCaptureWithUnlock(ctx, c, source, consent, acquisition.FormatIOSBackup, false, password)
}

func unlockSavedIOS(ctx context.Context, c Config, v *vault.Vault, original acquisition.Import, password []byte) (acquisition.Import, model.Check) {
	check := model.Check{ID: "ios-backup-decryption", Tool: "Guard/MVT", Status: "FAILED", ReasonCode: "IOS_UNLOCK_FAILED",
		Reason: "The backup could not be unlocked or a readable copy could not be made. Check the password and the saved files. The original was retained."}
	if c.MVT == nil || c.PythonSandbox == nil {
		check.Status, check.ReasonCode = "NOT_AVAILABLE", "MVT_IMPORT_NOT_READY"
		check.Reason = "Unlocking requires the reviewed isolated MVT runtime."
		return acquisition.Import{}, check
	}
	root, files, err := encryptedIOSMembers(original)
	if err != nil {
		return acquisition.Import{}, check
	}
	input, err := mountSavedIOSInput(ctx, original, v.ReadOnlySnapshot())
	if err != nil {
		check.ReasonCode, check.Reason = "MVT_SAVED_VIEW_UNAVAILABLE", "The authenticated read-only view of the original could not be opened."
		return acquisition.Import{}, check
	}
	defer input.Close()
	var extracted acquisition.Import
	err = process.UnlockIOSBackup(ctx, *c.PythonSandbox, c.Python, c.PythonSHA256, c.MVT.Runtime, input, root, password, func(stream io.Reader) error {
		extracted, err = preserveUnlockedIOS(ctx, v, stream, files)
		return err
	})
	if err != nil {
		return acquisition.Import{}, check
	}
	check.Status, check.ReasonCode = "COMPLETED", "IOS_UNLOCKED"
	check.Reason = "Guard opened the saved backup with the supplied password. The original and the readable files are retained in the encrypted case."
	scope := extracted.IOSUnlockCoverage
	if scope.Missing > 0 || len(scope.Unreadable) > 0 {
		check.Status, check.ReasonCode = "PARTIAL", "IOS_UNLOCK_PARTIAL"
		check.Reason = fmt.Sprintf("Guard unlocked %d files. %d were missing from the original and %d could not be read. The original is retained.", scope.Decoded, scope.Missing, len(scope.Unreadable))
	}
	return extracted, check
}

func encryptedIOSMembers(original acquisition.Import) (string, map[string]acquisition.ImportedFile, error) {
	paths := make(map[string]acquisition.ImportedFile, len(original.Files))
	for _, file := range original.Files {
		paths[file.Path] = file
	}
	root := ""
	for name := range paths {
		if path.Base(name) == "Info.plist" {
			dir := path.Dir(name)
			if _, ok := paths[path.Join(dir, "Manifest.plist")]; !ok {
				continue
			}
			if root != "" {
				return "", nil, errors.New("multiple iOS backups in selected input")
			}
			root = dir
		}
	}
	if root == "" || paths[path.Join(root, "Manifest.db")].Size == 0 {
		return "", nil, errors.New("iOS backup control files are missing")
	}
	for _, sidecar := range []string{"Manifest.db-wal", "Manifest.db-journal", "Manifest.db-shm"} {
		if _, ok := paths[path.Join(root, sidecar)]; ok {
			return "", nil, errors.New("backup manifest has live sidecars")
		}
	}
	files := make(map[string]acquisition.ImportedFile, len(paths))
	for name, file := range paths {
		if root == "." {
			files[name] = file
		} else if relative, ok := strings.CutPrefix(name, root+"/"); ok {
			files[relative] = file
		}
	}
	return root, files, nil
}

func preserveUnlockedIOS(ctx context.Context, v *vault.Vault, stream io.Reader, originals map[string]acquisition.ImportedFile) (acquisition.Import, error) {
	result := acquisition.Import{Format: acquisition.FormatIOSBackup, IOSDecryptionReceipt: true, IOSUnlocked: true, SourceIntegrity: "NOT_AVAILABLE"}
	reader := tar.NewReader(stream)
	seen := make(map[string]bool)
	for {
		member, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return result, err
		}
		if member.Name == "guard-unlock-coverage.json" {
			if member.Typeflag != tar.TypeReg || member.Size < 0 || member.Size > 2<<20 {
				return result, errors.New("invalid iOS unlock coverage frame")
			}
			raw, err := io.ReadAll(reader)
			var coverage acquisition.IOSUnlockCoverage
			if err != nil || json.Unmarshal(raw, &coverage) != nil {
				return result, errors.New("invalid iOS unlock coverage record")
			}
			if _, err := reader.Next(); err != io.EOF {
				return result, errors.New("unexpected data after iOS unlock coverage")
			}
			result.IOSUnlockCoverage = &coverage
			break
		}
		file, ok := originals[member.Name]
		if member.Typeflag != tar.TypeReg || !ok || seen[member.Name] || !iosExtractedMemberName(member.Name) ||
			member.Size > file.Size || member.Size > vault.MaxBackupSize-result.TotalBytes ||
			len(result.Files) >= acquisition.IOSBackupFileLimit-1 {
			return result, errors.New("unexpected decrypted backup member")
		}
		saved, err := acquisition.PreserveExtractedMember(ctx, v, member.Name, fmt.Sprintf("ios-plain.%05d.bin", len(result.Files)), member.Size, reader)
		if err != nil {
			return result, err
		}
		if strings.HasSuffix(saved.Path, ".plist") && saved.SHA256 != file.SHA256 {
			return result, errors.New("decrypted copy changed an original control file")
		}
		if saved.Path == "Manifest.db" && saved.SHA256 == file.SHA256 {
			return result, errors.New("backup manifest was not decrypted")
		}
		seen[saved.Path] = true
		result.TotalBytes += saved.Size
		result.Files = append(result.Files, saved)
	}
	if !seen["Manifest.db"] || !seen["Manifest.plist"] || !seen["Info.plist"] {
		return result, errors.New("decrypted backup control files are missing")
	}
	control := 3
	if seen["Status.plist"] {
		control++
	}
	scope := result.IOSUnlockCoverage
	if scope == nil || scope.Decoded != len(result.Files)-control || scope.Missing < 0 ||
		scope.Missing > acquisition.IOSBackupFileLimit || len(scope.Unreadable) > len(originals)-len(result.Files) {
		return result, errors.New("iOS unlock coverage disagrees with its members")
	}
	for _, name := range scope.Unreadable {
		if _, ok := originals[name]; !ok || seen[name] || !iosExtractedMemberName(name) || len(name) != 43 {
			return result, errors.New("invalid unreadable iOS member")
		}
		seen[name] = true
	}
	// The existing MVT input uses the same receipt schema as decrypt-backup
	// --hashes. Both sets here are computed from the encrypted case inventory.
	type hashRow struct {
		Path string `json:"file_path"`
		Hash string `json:"sha256"`
	}
	from, to := make([]hashRow, 0, len(originals)), make([]hashRow, 0, len(result.Files))
	for name, file := range originals {
		from = append(from, hashRow{name, file.SHA256})
	}
	for _, file := range result.Files {
		to = append(to, hashRow{file.Path, file.SHA256})
	}
	slices.SortFunc(from, func(a, b hashRow) int { return strings.Compare(a.Path, b.Path) })
	slices.SortFunc(to, func(a, b hashRow) int { return strings.Compare(a.Path, b.Path) })
	raw, err := json.Marshal(map[string][]hashRow{"encrypted": from, "decrypted": to})
	if err != nil {
		return result, err
	}
	receipt, err := acquisition.PreserveExtractedMember(ctx, v, "info.json", "ios-unlock.hashes.json", int64(len(raw)), bytes.NewReader(raw))
	if err != nil {
		return result, err
	}
	result.Files = append(result.Files, receipt)
	result.TotalBytes += receipt.Size
	slices.SortFunc(result.Files, func(a, b acquisition.ImportedFile) int { return strings.Compare(a.Path, b.Path) })
	digest := sha256.New()
	for _, file := range result.Files {
		fmt.Fprintf(digest, "%s\x00%d\x00%s\n", file.Path, file.Size, file.SHA256)
	}
	result.SourceSHA256, result.Complete = fmt.Sprintf("%x", digest.Sum(nil)), true
	return result, nil
}

func iosExtractedMemberName(name string) bool {
	switch name {
	case "Info.plist", "Manifest.plist", "Status.plist", "Manifest.db":
		return true
	}
	if len(name) != 43 || name[2] != '/' || name[:2] != name[3:5] || strings.ToLower(name) != name {
		return false
	}
	_, err := hex.DecodeString(name[3:])
	return err == nil
}
