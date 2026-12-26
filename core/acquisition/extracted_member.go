package acquisition

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/earendel-dev/guard/core/storage"
	"github.com/earendel-dev/guard/core/vault"
)

// PreserveExtractedMember accepts one bounded, framed regular file. The path
// is recorded as evidence and never used as a destination on the host.
func PreserveExtractedMember(ctx context.Context, v *vault.Vault, name, artifact string, size int64, input io.Reader) (ImportedFile, error) {
	file := ImportedFile{Path: name, Artifact: artifact, Size: size, Mode: "-rw-------", Status: "NOT_IMPORTED"}
	if size < 0 || size > vault.MaxBackupSize || !ValidRelativePath(name) {
		return file, errors.New("invalid extracted file size or name")
	}
	if len(v.Entries)+4+int((size+vault.BackupChunkSize-1)/vault.BackupChunkSize) >= vault.MaxCaseEntries-1024 {
		return file, errors.New("case has insufficient inventory space for this file")
	}
	if size > 32<<20 {
		err := captureLargeSavedChunks(v, &file, func(visit func([]byte) error) error {
			return visitSizedChunks(ctx, input, size, vault.BackupChunkSize, visit)
		})
		return file, err
	}
	if err := ctx.Err(); err != nil {
		return file, err
	}
	if n, err := storage.AvailableBytes(v.Root); err != nil || n < (256<<20)+uint64(size)+4096 {
		return file, errors.New("insufficient case storage for extracted file")
	}
	data := make([]byte, size)
	defer clear(data)
	if _, err := io.ReadFull(input, data); err != nil {
		return file, err
	}
	if err := v.Put(artifact, data); err != nil {
		return file, err
	}
	file.SHA256, file.Status = fmt.Sprintf("%x", sha256.Sum256(data)), "PRESERVED"
	return file, nil
}
