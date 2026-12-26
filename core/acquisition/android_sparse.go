package acquisition

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"sort"

	"github.com/earendel-dev/guard/core/vault"
)

const (
	sparseRaw      = 0xcac1
	sparseFill     = 0xcac2
	sparseDontCare = 0xcac3
	sparseCRC      = 0xcac4
)

type sparseExtent struct {
	start, end, source int64
	kind               uint16
	fill               [4]byte
}

type sparseCRCPoint struct {
	end int64
	crc uint32
}

// AndroidSparseImage reads the verified expansion of an AOSP sparse image
// without allocating or writing a full-size plaintext image.
type AndroidSparseImage struct {
	source  io.ReaderAt
	extents []sparseExtent
	Size    int64
}

func OpenAndroidSparseImage(ctx context.Context, r io.ReaderAt, size int64) (*AndroidSparseImage, error) {
	const headerSize, chunkSize = 28, 12
	var header [headerSize]byte
	if _, err := r.ReadAt(header[:], 0); err != nil {
		return nil, err
	}
	u := binary.LittleEndian
	from := int64(u.Uint16(header[8:]))
	chunkHeader := int64(u.Uint16(header[10:]))
	block := int64(u.Uint32(header[12:]))
	blocks := int64(u.Uint32(header[16:]))
	count := int64(u.Uint32(header[20:]))
	if u.Uint32(header[:]) != 0xed26ff3a || u.Uint16(header[4:]) != 1 ||
		from < headerSize || from > size || chunkHeader < chunkSize ||
		block < 4 || block%4 != 0 || blocks < 1 || blocks > vault.MaxBackupSize/block ||
		count < 1 || count > 1<<20 || count > (size-from)/chunkHeader {
		return nil, errors.New("invalid Android sparse image header")
	}
	expanded := &AndroidSparseImage{source: r, Size: block * blocks}
	var at int64
	var checks []sparseCRCPoint
	for i := int64(0); i < count; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var h [chunkSize]byte
		if from > size-chunkHeader {
			return nil, errors.New("truncated Android sparse chunk header")
		}
		if _, err := r.ReadAt(h[:], from); err != nil {
			return nil, err
		}
		declared, total := int64(u.Uint32(h[4:])), int64(u.Uint32(h[8:]))
		if total < chunkHeader || total > size-from || declared > (expanded.Size-at)/block {
			return nil, errors.New("invalid Android sparse chunk bounds")
		}
		item := sparseExtent{start: at, end: at + declared*block, source: from + chunkHeader, kind: u.Uint16(h[:])}
		body := total - chunkHeader
		switch item.kind {
		case sparseRaw:
			if body != item.end-item.start {
				return nil, errors.New("Android sparse raw block has a different declared size")
			}
		case sparseFill, sparseCRC:
			if body != 4 {
				return nil, errors.New("Android sparse fill or checksum must be four bytes")
			}
			if _, err := r.ReadAt(item.fill[:], item.source); err != nil {
				return nil, err
			}
		case sparseDontCare:
			if body != 0 {
				return nil, errors.New("Android sparse zero block contains data")
			}
		default:
			return nil, errors.New("unknown Android sparse chunk type")
		}
		if item.kind == sparseCRC {
			if declared != 0 {
				return nil, errors.New("Android sparse checksum advances the logical image")
			}
			checks = append(checks, sparseCRCPoint{at, u.Uint32(item.fill[:])})
		} else {
			if declared == 0 {
				return nil, errors.New("empty Android sparse extent")
			}
			expanded.extents = append(expanded.extents, item)
			at = item.end
		}
		from += total
	}
	if from != size || at != expanded.Size {
		return nil, errors.New("Android sparse expansion does not match the claimed source or output length")
	}
	if checksum := u.Uint32(header[24:]); checksum != 0 {
		checks = append(checks, sparseCRCPoint{expanded.Size, checksum})
	}
	if len(checks) != 0 {
		buffer := make([]byte, 256<<10)
		defer clear(buffer)
		hash := crc32.NewIEEE()
		var checked int64
		for _, point := range checks {
			for checked < point.end {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				data := buffer[:min(point.end-checked, int64(len(buffer)))]
				if _, err := expanded.ReadAt(data, checked); err != nil {
					return nil, err
				}
				hash.Write(data)
				checked += int64(len(data))
			}
			if hash.Sum32() != point.crc {
				return nil, errors.New("Android sparse image checksum mismatch")
			}
		}
	}
	return expanded, nil
}

func (s *AndroidSparseImage) ReadAt(p []byte, offset int64) (int, error) {
	if offset < 0 || offset > s.Size {
		return 0, io.EOF
	}
	length := len(p)
	p = p[:min(int64(length), s.Size-offset)]
	written := 0
	index := sort.Search(len(s.extents), func(i int) bool { return s.extents[i].end > offset })
	for len(p) != 0 {
		item := s.extents[index]
		data := p[:min(int64(len(p)), item.end-offset)]
		switch item.kind {
		case sparseRaw:
			n, err := s.source.ReadAt(data, item.source+offset-item.start)
			if err != nil {
				return written + n, err
			}
			if n != len(data) {
				return written + n, io.ErrUnexpectedEOF
			}
		case sparseFill:
			for i := range data {
				data[i] = item.fill[(offset-item.start+int64(i))%4]
			}
		case sparseDontCare:
			clear(data)
		}
		written += len(data)
		offset += int64(len(data))
		p = p[len(data):]
		index++
	}
	if written != length {
		return written, io.EOF
	}
	return written, nil
}
