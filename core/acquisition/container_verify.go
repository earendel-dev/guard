package acquisition

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"time"

	"github.com/earendel-dev/guard/core/vault"
)

// verifyContainerFiles checks semantic agreement between preserved ZIP bytes and replayed logical files.
func verifyContainerFiles(ctx context.Context, imported *Import, v *vault.Vault) error {
	container := imported.Container
	raw := newSealedChunkReader(ctx, v, container.Chunks, container.Size, vault.ImportedZIPChunkSize)
	defer raw.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, io.NewSectionReader(raw, 0, container.Size))
	if err != nil || size != container.Size || hex.EncodeToString(hash.Sum(nil)) != container.SHA256 {
		return errors.Join(err, errors.New("original ZIP container snapshot mismatch"))
	}
	files, err := readZIPMembersForFormat(raw, container.Size, imported.Format == FormatAndroidQF || imported.Format == FormatSamsungBackup || imported.Format == FormatIOSBackup || imported.Format == FormatIOSFilesystem, imported.Format)
	if err != nil {
		return err
	}
	if len(files) != len(imported.Files) {
		return errors.New("original ZIP and replay inventory disagree")
	}
	for i, file := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		expected := imported.Files[i]
		if file.Name != expected.Path || file.UncompressedSize64 != uint64(expected.Size) {
			return errors.New("original ZIP and replay file identity disagree")
		}
		if (imported.Format == "" || imported.Format == FormatAndroidQF || imported.Format == FormatSamsungBackup) && AndroidQFLogPath(file.Name) {
			recorded := zipLogTime(file)
			if file.Modified.UTC().Format(time.RFC3339Nano) != expected.Modified || expected.ZIPLogTime != "" && expected.ZIPLogTime != recorded {
				return errors.New("original ZIP and replay log modification times disagree")
			}
			imported.Files[i].ZIPLogTime = recorded
		}
		stream, err := file.Open()
		if err != nil {
			return err
		}
		hash := sha256.New()
		limit := int64(32 << 20)
		if len(expected.Chunks) > 0 {
			limit = expected.Size
		}
		size, err := io.Copy(hash, io.LimitReader(stream, limit+1))
		stream.Close()
		if err != nil || size != expected.Size || hex.EncodeToString(hash.Sum(nil)) != expected.SHA256 {
			return errors.New("original ZIP and replay plaintext digest disagree")
		}
	}
	return nil
}
