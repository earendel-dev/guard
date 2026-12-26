// Package integrity provides bounded hashing shared by acquisition and sandbox policy.
package integrity

import (
	"context"
	"errors"
	"io"
)

// Digest hashes a bounded regular file and refuses symlinks or raced oversized content.
func Digest(path string) (string, error) {
	sample, err := SampleFile(context.Background(), path)
	return sample.SHA256, err
}

// ReadFileBounded refuses links/devices and bounds allocation even during raced file growth.
func ReadFileBounded(path string, limit int64) ([]byte, error) {
	if limit < 1 || limit > 256<<20 {
		return nil, errors.New("invalid component read limit")
	}
	f, info, e := openBounded(path, limit)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	data, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(data)) > limit {
		return nil, errors.New("component exceeded read limit")
	}
	if e = verifyStable(path, info, f); e != nil {
		return nil, e
	}
	return data, nil
}
