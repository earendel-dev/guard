package acquisition

import (
	"context"
	"errors"
	"io"

	"github.com/earendel-dev/guard/core/vault"
)

// SealedChunkReader reads verified 8 MiB original-file artifacts, caching one
// chunk. Callers keep one reader per operation and clear its last buffer.
type SealedChunkReader struct {
	ctx       context.Context
	vault     *vault.Vault
	names     []string
	size      int64
	chunkSize int64
	index     int
	data      []byte
}

func NewSealedChunkReader(ctx context.Context, v *vault.Vault, names []string, size int64) *SealedChunkReader {
	return newSealedChunkReader(ctx, v, names, size, vault.BackupChunkSize)
}

func newSealedChunkReader(ctx context.Context, v *vault.Vault, names []string, size, chunkSize int64) *SealedChunkReader {
	return &SealedChunkReader{ctx: ctx, vault: v, names: names, size: size, chunkSize: chunkSize, index: -1}
}

func (r *SealedChunkReader) Close() {
	clear(r.data)
	r.data, r.index = nil, -1
}

func (r *SealedChunkReader) ReadAt(dst []byte, offset int64) (int, error) {
	if offset < 0 || offset > r.size {
		return 0, io.EOF
	}
	wanted := len(dst)
	dst = dst[:min(int64(wanted), r.size-offset)]
	written := 0
	for len(dst) > 0 {
		if err := r.ctx.Err(); err != nil {
			return written, err
		}
		index, start := int(offset/r.chunkSize), int(offset%r.chunkSize)
		if index >= len(r.names) {
			return written, errors.New("preserved original chunk missing")
		}
		if index != r.index {
			clear(r.data)
			r.data, r.index = nil, -1
			data, err := r.vault.ReadVerified(r.names[index])
			if err != nil {
				return written, err
			}
			if int64(len(data)) != min(r.chunkSize, r.size-int64(index)*r.chunkSize) {
				clear(data)
				return written, errors.New("preserved original chunk size mismatch")
			}
			r.data, r.index = data, index
		}
		n := copy(dst, r.data[start:])
		written, offset, dst = written+n, offset+int64(n), dst[n:]
	}
	if written != wanted {
		return written, io.EOF
	}
	return written, nil
}
