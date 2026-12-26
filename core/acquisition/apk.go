package acquisition

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"regexp"
)

var dexName = regexp.MustCompile(`^classes([2-9]|[1-9][0-9]+)?\.dex$`)

// Bound total derived bytes per APK independently of the 32 MiB member limit.
// The same ceiling is reserved before capture and used during authenticated replay.
const MaxAPKDEXBytes = 256 << 20
const MaxAPKZIPEntries = 131072

// APKDEXBudget bounds the total decompression work across multiple archives.
// An admitted member counts even if its read or integrity check fails.
type APKDEXBudget struct {
	Bytes   uint64
	Members int
}

// APKDEX returns exact top-level DEX members without extracting archive paths.
// Any ambiguous, encrypted, truncated or over-budget DEX invalidates this derivation.
func APKDEX(ctx context.Context, data []byte) (map[string][]byte, error) {
	budget := APKDEXBudget{Bytes: MaxAPKDEXBytes, Members: 128}
	return budget.Extract(ctx, data)
}

func (budget *APKDEXBudget) Extract(ctx context.Context, data []byte) (map[string][]byte, error) {
	return budget.extract(ctx, data, false)
}

// ExtractAvailable keeps independently verified members after a member-level
// failure or a member exceeding the remaining expansion budget. Ambiguous
// inventories still reject the entire archive before any member is read.
// A non-nil error with a result means that coverage is partial.
func (budget *APKDEXBudget) ExtractAvailable(ctx context.Context, data []byte) (map[string][]byte, error) {
	return budget.extract(ctx, data, true)
}

func (budget *APKDEXBudget) extract(ctx context.Context, data []byte, keepValid bool) (map[string][]byte, error) {
	if len(data) > 32<<20 {
		return nil, errors.New("invalid bounded APK ZIP")
	}
	return budget.extractReader(ctx, bytes.NewReader(data), int64(len(data)), keepValid)
}

// ExtractAvailableReader reads from a complete authenticated APK without
// buffering the original archive. Check its central directory before parsing.
func (budget *APKDEXBudget) ExtractAvailableReader(ctx context.Context, source io.ReaderAt, size int64) (map[string][]byte, error) {
	if err := CheckAPKZIPDirectory(source, size); err != nil {
		return nil, err
	}
	return budget.extractReader(ctx, source, size, true)
}

func CheckAPKZIPDirectory(source io.ReaderAt, size int64) error {
	_, _, err := boundedZIPDirectory(source, size, MaxAPKZIPEntries)
	return err
}

func (budget *APKDEXBudget) extractReader(ctx context.Context, source io.ReaderAt, size int64, keepValid bool) (map[string][]byte, error) {
	reader, err := zip.NewReader(source, size)
	if err != nil {
		return nil, errors.New("invalid bounded APK ZIP")
	}
	if len(reader.File) == 0 || len(reader.File) > MaxAPKZIPEntries {
		return nil, errors.New("APK inventory exceeds bounds")
	}
	seen := map[string]bool{}
	var members []*zip.File
	remaining := min(budget.Bytes, uint64(MaxAPKDEXBytes))
	memberLimit := min(budget.Members, 128)
	skipped := 0
	for _, file := range reader.File {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if seen[file.Name] {
			return nil, errors.New("duplicate APK member")
		}
		seen[file.Name] = true
		if !dexName.MatchString(file.Name) {
			continue
		}
		if !file.Mode().IsRegular() || file.Flags&1 != 0 || file.UncompressedSize64 > 32<<20 ||
			file.UncompressedSize64 > remaining || len(members) >= memberLimit {
			if !keepValid {
				return nil, errors.New("unsupported APK DEX expansion or member budget exceeded")
			}
			skipped++
			continue
		}
		remaining -= file.UncompressedSize64
		members = append(members, file)
	}
	result := make(map[string][]byte, len(members))
	failed := 0
	for _, file := range members {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		budget.Bytes -= file.UncompressedSize64
		budget.Members--
		content, err := readAPKDEX(ctx, file)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			if !keepValid {
				return nil, err
			}
			failed++
			continue
		}
		result[file.Name] = content
	}
	if skipped > 0 {
		return result, fmt.Errorf("%d of %d DEX members skipped by type, encryption or expansion limits; %d failed validation", skipped, len(members)+skipped, failed)
	}
	if failed > 0 {
		return result, fmt.Errorf("%d of %d DEX members failed size, checksum or format validation", failed, len(members))
	}
	return result, nil
}

func readAPKDEX(ctx context.Context, file *zip.File) ([]byte, error) {
	source, err := file.Open()
	if err != nil {
		return nil, err
	}
	content, readError := io.ReadAll(io.LimitReader(apkDEXReader{ctx, source}, int64(file.UncompressedSize64)+1))
	closeError := source.Close()
	if readError != nil || closeError != nil || uint64(len(content)) != file.UncompressedSize64 || crc32.ChecksumIEEE(content) != file.CRC32 {
		return nil, errors.New("APK member checksum or size mismatch")
	}
	if len(content) < 8 || !bytes.HasPrefix(content, []byte("dex\n")) || content[7] != 0 {
		return nil, errors.New("unsupported DEX header")
	}
	return content, nil
}

type apkDEXReader struct {
	ctx context.Context
	io.Reader
}

func (r apkDEXReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p[:min(len(p), 64<<10)])
}
