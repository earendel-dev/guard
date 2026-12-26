package investigation

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

// mountSavedIOSInput exposes only the preserved members of a fully captured
// logical backup. No acquisition directory or writable original is mounted.
func mountSavedIOSInput(ctx context.Context, imported acquisition.Import, v *vault.Vault) (*process.EvidenceArchive, error) {
	files := make([]process.EvidenceTreeFile, len(imported.Files))
	for i, file := range imported.Files {
		if file.Status != "PRESERVED" || !acquisition.ValidRelativePath(file.Path) {
			return nil, errors.New("invalid member in the saved iOS input")
		}
		files[i] = process.EvidenceTreeFile{Path: file.Path, Size: file.Size}
	}
	var mu sync.Mutex
	var single []byte
	var chunks *acquisition.SealedChunkReader
	current := -1
	clearCache := func() {
		clear(single)
		single = nil
		if chunks != nil {
			chunks.Close()
			chunks = nil
		}
		current = -1
	}
	read := func(index int, dest []byte, offset int64) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		file := imported.Files[index]
		if current != index {
			clearCache()
			if len(file.Chunks) == 0 {
				data, err := v.ReadVerified(file.Artifact)
				if err != nil || int64(len(data)) != file.Size || fmt.Sprintf("%x", sha256.Sum256(data)) != file.SHA256 {
					clear(data)
					return 0, errors.Join(err, errors.New("saved iOS member failed digest verification"))
				}
				single = data
			} else {
				chunks = acquisition.NewSealedChunkReader(ctx, v, file.Chunks, file.Size)
			}
			current = index
		}
		if chunks != nil {
			return chunks.ReadAt(dest, offset)
		}
		if offset < 0 || offset >= file.Size {
			return 0, io.EOF
		}
		n := copy(dest, single[offset:])
		if n < len(dest) {
			return n, io.EOF
		}
		return n, nil
	}
	return process.NewEvidenceTree(ctx, files, imported.TotalBytes, imported.SourceSHA256, read, func() {
		mu.Lock()
		defer mu.Unlock()
		clearCache()
	})
}
