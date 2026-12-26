package integrity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"time"
)

// FileSample binds a bounded digest to the descriptor identity and observed disk metadata.
type FileSample struct {
	SHA256   string      `json:"sha256"`
	Size     int64       `json:"size"`
	Mode     string      `json:"mode"`
	Modified time.Time   `json:"modified"`
	Info     os.FileInfo `json:"-"`
}

func sameMetadata(a, b os.FileInfo) bool {
	return a != nil && b != nil && a.Mode().IsRegular() && b.Mode().IsRegular() && os.SameFile(a, b) && a.Size() == b.Size() && a.Mode() == b.Mode() && a.ModTime().Equal(b.ModTime())
}

func openBounded(path string, limit int64) (*os.File, os.FileInfo, error) {
	initial, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	return openPinned(path, initial, limit)
}

// openPinned refuses raced links/devices and compares the actual opened descriptor before reading.
func openPinned(path string, initial os.FileInfo, limit int64) (*os.File, os.FileInfo, error) {
	if initial == nil || !initial.Mode().IsRegular() || initial.Size() < 0 || initial.Size() > limit {
		return nil, nil, errors.New("component must be a bounded regular file")
	}
	file, err := openRegular(path)
	if err != nil {
		return nil, nil, err
	}
	actual, err := file.Stat()
	if err != nil || !sameMetadata(initial, actual) {
		file.Close()
		return nil, nil, errors.New("component identity changed before read")
	}
	return file, actual, nil
}

func verifyStable(path string, initial os.FileInfo, file *os.File) error {
	end, err := file.Stat()
	if err != nil || !sameMetadata(initial, end) {
		return errors.New("component metadata changed during read")
	}
	current, err := os.Lstat(path)
	if err != nil || !sameMetadata(initial, current) {
		return errors.New("component pathname changed during read")
	}
	return nil
}

type contextReader struct {
	ctx    context.Context
	source io.Reader
}

func (r contextReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.source.Read(data)
}

// SampleFile hashes complete regular-file bytes with cancellation between bounded reads.
// Kernel/filesystem stalls and privileged restoration between observations remain outside this proof.
func SampleFile(ctx context.Context, path string) (FileSample, error) {
	return SampleFileLimit(ctx, path, 256<<20)
}

// SampleFileLimit applies the caller's remaining whole-file budget before reading any bytes.
func SampleFileLimit(ctx context.Context, path string, limit int64) (FileSample, error) {
	return copySample(ctx, path, limit, io.Discard)
}

// CopyVerified streams a complete pinned file into private storage, checking descriptor
// identity, metadata, byte count and digest. The destination can contain an untrusted
// prefix on any error: callers must discard it and never expose it before success.
func CopyVerified(ctx context.Context, path, expected string, limit int64, destination io.Writer) (FileSample, error) {
	decoded, err := hex.DecodeString(expected)
	if err != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != expected || destination == nil {
		return FileSample{}, errors.New("invalid verified-copy provenance or destination")
	}
	sample, err := copySample(ctx, path, limit, destination)
	if err != nil {
		return FileSample{}, err
	}
	if sample.SHA256 != expected {
		return FileSample{}, errors.New("component snapshot integrity mismatch")
	}
	return sample, nil
}

func copySample(ctx context.Context, path string, limit int64, destination io.Writer) (FileSample, error) {
	var sample FileSample
	if limit < 0 || limit > 256<<20 {
		return sample, errors.New("invalid complete-file digest budget")
	}
	if err := ctx.Err(); err != nil {
		return sample, err
	}
	file, info, err := openBounded(path, limit)
	if err != nil {
		return sample, err
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.CopyBuffer(io.MultiWriter(destination, hash), contextReader{ctx, io.LimitReader(file, limit+1)}, make([]byte, 64<<10))
	if err != nil {
		return sample, err
	}
	if size != info.Size() || size > limit {
		return sample, errors.New("component byte count changed during digest")
	}
	if err = ctx.Err(); err != nil {
		return sample, err
	}
	if err = verifyStable(path, info, file); err != nil {
		return sample, err
	}
	return FileSample{SHA256: hex.EncodeToString(hash.Sum(nil)), Size: size, Mode: info.Mode().String(), Modified: info.ModTime().UTC(), Info: info}, nil
}
