package acquisition

import (
	"archive/zip"
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"
)

// APKMemberCheck describes the listed ZIP members only. CRC-32 and header
// agreement cannot authenticate the APK or replace a malware signature.
type APKMemberCheck struct {
	Entries  int    `json:"entries"`
	Verified int    `json:"verified"`
	Reason   string `json:"reason,omitempty"`
}

type apkRegion struct{ start, end int64 }

type boundedAPKReader struct {
	context.Context
	source io.ReaderAt
}

func (r boundedAPKReader) ReadAt(b []byte, off int64) (int, error) {
	if err := r.Err(); err != nil {
		return 0, err
	}
	return r.source.ReadAt(b, off)
}

// VerifyAPKMembers streams to a checksum without extracting files. Check all
// bounds and overlapping local records before decompressing the first entry.
func VerifyAPKMembers(ctx context.Context, source io.ReaderAt, size int64) (result APKMemberCheck) {
	if size <= 0 || size > 512<<20 || source == nil {
		result.Reason = "INPUT_LIMIT"
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	defer func() {
		if ctx.Err() != nil {
			result.Reason = "INTERRUPTED"
		}
	}()
	input := boundedAPKReader{ctx, source}
	result.Reason = "INVALID_DIRECTORY"
	count, central, err := boundedZIPDirectory(input, size, MaxAPKZIPEntries)
	if err != nil {
		return
	}
	result.Entries = count
	r, err := zip.NewReader(input, size)
	if err != nil || len(r.File) != count {
		return
	}
	cursor := central
	regions := make([]apkRegion, 0, count)
	names := make(map[string]bool, count)
	remaining := uint64(1 << 30)
	for _, file := range r.File {
		result.Reason = "UNSUPPORTED_MEMBER"
		name := strings.TrimSuffix(file.Name, "/")
		if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\\x00") || names[name] ||
			file.Flags & ^uint16(0x80e) != 0 || file.Method != zip.Deflate && file.Method != zip.Store ||
			!file.Mode().IsRegular() && !(file.Mode().IsDir() && file.UncompressedSize64 == 0 && file.CompressedSize64 == 0) {
			return
		}
		names[name] = true
		if file.UncompressedSize64 > remaining || file.UncompressedSize64 > 256<<20 {
			result.Reason = "EXPANSION_LIMIT"
			return
		}
		remaining -= file.UncompressedSize64
		region, next, ok := apkMemberRegion(input, cursor, central, file)
		if !ok {
			result.Reason = "INCONSISTENT_HEADERS"
			return
		}
		regions = append(regions, region)
		cursor = next
	}
	slices.SortFunc(regions, func(a, b apkRegion) int { return int(a.start - b.start) })
	for i := 1; i < len(regions); i++ {
		if regions[i].start < regions[i-1].end {
			result.Reason = "OVERLAPPING_MEMBERS"
			return
		}
	}
	buf := make([]byte, 64<<10)
	defer clear(buf)
	checksum := crc32.NewIEEE()
	for _, file := range r.File {
		result.Reason = "MEMBER_INTEGRITY"
		stream, err := file.Open()
		if err != nil {
			return
		}
		checksum.Reset()
		n, err := io.CopyBuffer(checksum, io.LimitReader(apkDEXReader{ctx, stream}, int64(file.UncompressedSize64)+1), buf)
		closeErr := stream.Close()
		if err != nil || closeErr != nil || n != int64(file.UncompressedSize64) || checksum.Sum32() != file.CRC32 {
			return
		}
		result.Verified++
	}
	result.Reason = ""
	return
}

// Verify local offsets independently of the central directory. Alignment
// padding is allowed to differ between the two extra fields.
func apkMemberRegion(source io.ReaderAt, cursor, central int64, f *zip.File) (apkRegion, int64, bool) {
	var cd [46]byte
	var local [30]byte
	u := binary.LittleEndian
	if _, err := source.ReadAt(cd[:], cursor); err != nil || u.Uint32(cd[:]) != 0x02014b50 {
		return apkRegion{}, 0, false
	}
	start := int64(u.Uint32(cd[42:]))
	nameLen := int(u.Uint16(cd[28:]))
	if start > central-30 || nameLen != len(f.Name) || u.Uint16(cd[8:]) != f.Flags || u.Uint16(cd[10:]) != f.Method ||
		u.Uint32(cd[16:]) != f.CRC32 || uint64(u.Uint32(cd[20:])) != f.CompressedSize64 || uint64(u.Uint32(cd[24:])) != f.UncompressedSize64 {
		return apkRegion{}, 0, false
	}
	if _, err := source.ReadAt(local[:], start); err != nil || u.Uint32(local[:]) != 0x04034b50 ||
		u.Uint16(local[6:]) != f.Flags || u.Uint16(local[8:]) != f.Method || int(u.Uint16(local[26:])) != nameLen {
		return apkRegion{}, 0, false
	}
	off, err := f.DataOffset()
	if err != nil || off != start+30+int64(nameLen)+int64(u.Uint16(local[28:])) || off > central || int64(f.CompressedSize64) > central-off {
		return apkRegion{}, 0, false
	}
	name := make([]byte, nameLen)
	if _, err := source.ReadAt(name, start+30); err != nil || string(name) != f.Name {
		return apkRegion{}, 0, false
	}
	end := off + int64(f.CompressedSize64)
	descriptor := f.Flags&8 != 0
	for i := 0; i < 12; i += 4 {
		value := u.Uint32(local[14+i:])
		if value != u.Uint32(cd[16+i:]) && (!descriptor || value != 0) {
			return apkRegion{}, 0, false
		}
	}
	if descriptor {
		var data [16]byte
		if _, err := source.ReadAt(data[:], end); err != nil {
			return apkRegion{}, 0, false
		}
		pos := 0
		if u.Uint32(data[:]) == 0x08074b50 {
			pos = 4
		}
		if !slices.Equal(data[pos:pos+12], cd[16:28]) {
			return apkRegion{}, 0, false
		}
		end += int64(pos + 12)
		if end > central {
			return apkRegion{}, 0, false
		}
	}
	next := cursor + 46 + int64(nameLen) + int64(u.Uint16(cd[30:])) + int64(u.Uint16(cd[32:]))
	return apkRegion{start, end}, next, true
}
