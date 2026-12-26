package acquisition

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/earendel-dev/guard/core/storage"
	"github.com/earendel-dev/guard/core/vault"
)

type savedFileReceipt struct {
	Schema int    `json:"schema"`
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

func visitLargeSavedSource(ctx context.Context, root *os.Root, file sourceFile, visit func([]byte) error) error {
	stream, err := openSource(root, file.name)
	if err != nil {
		return err
	}
	defer stream.Close()
	unchanged := func() bool {
		info, err := stream.Stat()
		return err == nil && info.Mode().IsRegular() && os.SameFile(info, file.info) &&
			info.Size() == file.info.Size() && info.ModTime().Equal(file.info.ModTime())
	}
	if !unchanged() {
		return errors.New("large saved file source identity changed")
	}
	if err := visitSizedChunks(ctx, stream, file.info.Size(), vault.BackupChunkSize, visit); err != nil {
		return err
	}
	if !unchanged() {
		return errors.New("large saved file changed during the read")
	}
	return nil
}

func visitSizedChunks(ctx context.Context, stream io.Reader, size, chunkSize int64, visit func([]byte) error) error {
	buffer := make([]byte, chunkSize)
	defer clear(buffer)
	for remaining := size; remaining > 0; {
		if err := ctx.Err(); err != nil {
			return err
		}
		count := min(remaining, chunkSize)
		n, err := io.ReadFull(stream, buffer[:count])
		if err != nil {
			return err
		}
		if err := visit(buffer[:n]); err != nil {
			return err
		}
		remaining -= count
	}
	var following [1]byte
	if n, err := io.ReadFull(stream, following[:]); err != io.EOF || n != 0 {
		return errors.Join(err, errors.New("saved input did not end at its declared size"))
	}
	return ctx.Err()
}

func captureLargeSavedChunks(v *vault.Vault, file *ImportedFile, read func(func([]byte) error) error) error {
	digest := sha256.New()
	err := read(func(data []byte) error {
		available, err := storage.AvailableBytes(v.Root)
		if err != nil || available < (256<<20)+uint64(len(data))+4096 {
			return errors.New("insufficient case storage for the next encrypted file chunk and finalization")
		}
		name := fmt.Sprintf("%s.%03d.part", file.Artifact, len(file.Chunks))
		if err := v.Put(name, data); err != nil {
			return err
		}
		file.Chunks = append(file.Chunks, name)
		_, err = digest.Write(data)
		return err
	})
	if err != nil {
		return err
	}
	file.SHA256 = hex.EncodeToString(digest.Sum(nil))
	data, err := json.Marshal(savedFileReceipt{Schema: 1, Path: file.Path, Size: file.Size, SHA256: file.SHA256})
	if err != nil {
		return err
	}
	if err := v.Put(file.Artifact, data); err != nil {
		return err
	}
	file.ReceiptSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
	file.Status = "PRESERVED"
	return nil
}

func verifyLargeSavedFile(ctx context.Context, file ImportedFile, v *vault.Vault) error {
	if len(file.Chunks) == 0 || int64(len(file.Chunks)) != (file.Size+vault.BackupChunkSize-1)/vault.BackupChunkSize {
		return errors.New("large saved file chunk count disagrees with inventory")
	}
	data, err := v.ReadVerified(file.Artifact)
	var receipt savedFileReceipt
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != file.ReceiptSHA256 || json.Unmarshal(data, &receipt) != nil ||
		receipt.Schema != 1 || receipt.Path != file.Path || receipt.Size != file.Size || receipt.SHA256 != file.SHA256 {
		return errors.Join(err, errors.New("large saved file source receipt failed verification"))
	}
	reader := NewSealedChunkReader(ctx, v, file.Chunks, file.Size)
	defer reader.Close()
	digest := sha256.New()
	size, err := io.Copy(digest, io.NewSectionReader(reader, 0, file.Size))
	if err != nil || size != file.Size || hex.EncodeToString(digest.Sum(nil)) != file.SHA256 {
		return errors.Join(err, errors.New("large saved file reassembly failed verification"))
	}
	return nil
}
