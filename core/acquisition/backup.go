package acquisition

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/earendel-dev/guard/core/vault"
)

// CaptureBackup preserves an opaque regular file without opening its format,
// extracting archives, requesting a password or treating it as analyzed input.
func CaptureBackup(ctx context.Context, path, kind string, v *vault.Vault) (vault.Backup, error) {
	return CaptureBackupBounded(ctx, path, kind, v, vault.MaxBackupSize)
}

// CaptureBackupBounded refuses oversized inputs before reading any source bytes.
func CaptureBackupBounded(ctx context.Context, path, kind string, v *vault.Vault, limit int64) (vault.Backup, error) {
	var result vault.Backup
	if limit < 0 || limit > vault.MaxBackupSize {
		return result, errors.New("invalid source preservation bound")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return result, err
	}
	root, err := os.OpenRoot(filepath.Dir(abs))
	if err != nil {
		return result, err
	}
	defer root.Close()
	name := filepath.Base(abs)
	initial, err := root.Lstat(name)
	if err != nil {
		return result, err
	}
	if !initial.Mode().IsRegular() || initial.Size() > limit {
		return result, errors.New("source must be a regular file within the explicit preservation bound; links/devices/directories rejected")
	}
	file, err := openSource(root, name)
	if err != nil {
		return result, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return result, err
	}
	unchanged := func(info os.FileInfo) bool {
		return info.Mode().IsRegular() && os.SameFile(initial, info) && info.Size() == initial.Size() && info.ModTime().Equal(initial.ModTime())
	}
	if !unchanged(opened) {
		return result, errors.New("backup source changed before capture")
	}
	result, err = v.PutBackup(ctx, file, initial.Size(), kind)
	if err != nil {
		return result, err
	}
	if _, err = file.Seek(0, 0); err != nil {
		return result, err
	}
	digest := sha256.New()
	buffer := make([]byte, 1<<20)
	defer clear(buffer)
	var total int64
	for {
		if err = ctx.Err(); err != nil {
			return result, err
		}
		n, e := file.Read(buffer)
		total += int64(n)
		if total > initial.Size() {
			return result, errors.New("backup grew during source verification")
		}
		digest.Write(buffer[:n])
		if e == io.EOF {
			break
		}
		if e != nil {
			return result, e
		}
	}
	if total != initial.Size() || hex.EncodeToString(digest.Sum(nil)) != result.SHA256 {
		return result, errors.New("backup bytes changed during capture")
	}
	end, err := file.Stat()
	if err != nil {
		return result, err
	}
	selected, err := root.Lstat(name)
	if err != nil {
		return result, err
	}
	if !unchanged(end) || !unchanged(selected) {
		return result, errors.New("backup source identity/size/time changed")
	}
	result.Complete = true
	return result, nil
}
