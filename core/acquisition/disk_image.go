package acquisition

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/earendel-dev/guard/core/vault"
)

type DiskImageInventory struct {
	Schema       int             `json:"schema"`
	SourceSHA256 string          `json:"source_sha256"`
	SourceSize   int64           `json:"source_size"`
	Layout       string          `json:"layout"`
	SectorSize   int64           `json:"sector_size,omitempty"`
	BackupGPT    string          `json:"backup_gpt,omitempty"`
	Partitions   []DiskPartition `json:"partitions,omitempty"`
	Signature    string          `json:"filesystem_signature,omitempty"`
}

type DiskPartition struct {
	Index     int    `json:"index"`
	Offset    int64  `json:"offset"`
	Size      int64  `json:"size"`
	Type      string `json:"type_guid,omitempty"`
	MBRType   uint8  `json:"type_mbr,omitempty"`
	Name      string `json:"name,omitempty"`
	Signature string `json:"filesystem_signature,omitempty"`
}

// InventoryDiskImage reads bounded image headers from the preserved original.
// It does not open a device, mount a filesystem or interpret any file contents.
func InventoryDiskImage(ctx context.Context, v *vault.Vault, b vault.Backup) (DiskImageInventory, error) {
	if !b.Complete || b.Kind != vault.DiskImage || b.Size < 0 || b.Size > vault.MaxBackupSize ||
		int64(len(b.Chunks)) != (b.Size+vault.BackupChunkSize-1)/vault.BackupChunkSize {
		return DiskImageInventory{}, errors.New("a complete preserved disk image is required")
	}
	reader := NewSealedChunkReader(ctx, v, b.Chunks, b.Size)
	defer reader.Close()
	result, err := readDiskImage(reader, b.Size)
	result.Schema, result.SourceSHA256, result.SourceSize = 1, b.SHA256, b.Size
	return result, err
}

// ProbeDiskImage inspects a verified logical image view, such as an Android
// sparse expansion, using the same layout rules as the original inventory.
func ProbeDiskImage(r io.ReaderAt, size int64) (DiskImageInventory, error) {
	if size < 0 || size > vault.MaxBackupSize {
		return DiskImageInventory{}, errors.New("invalid logical disk image size")
	}
	return readDiskImage(r, size)
}

func readDiskImage(r io.ReaderAt, size int64) (DiskImageInventory, error) {
	result := DiskImageInventory{Layout: "UNKNOWN"}
	var prefix [8192]byte
	h := prefix[:min(size, int64(len(prefix)))]
	if len(h) > 0 {
		if _, err := r.ReadAt(h, 0); err != nil {
			return result, err
		}
	}
	// Treat competing primary signatures as ambiguous without selecting a sector size.
	for _, sector := range []int64{512, 4096} {
		if size >= sector+8 && string(h[sector:sector+8]) == "EFI PART" {
			if result.SectorSize != 0 {
				result.Layout, result.SectorSize = "AMBIGUOUS_GPT", 0
				return result, nil
			}
			result.SectorSize = sector
		}
	}
	if sector := result.SectorSize; sector != 0 {
		result.Layout = "UNVERIFIED_GPT"
		if size%sector != 0 || size < 4*sector {
			return result, nil
		}
		last := uint64(size/sector - 1)
		primary, err := readGPT(r, sector, 1, last)
		if err != nil || primary == nil {
			return result, err
		}
		result.Partitions = gptPartitions(primary, sector)
		if result.Partitions == nil {
			return result, nil
		}
		result.Layout, result.BackupGPT = "GPT", "MISSING_OR_MISMATCHED"
		backup, err := readGPT(r, sector, last, 1)
		if err != nil {
			return result, err
		}
		if backup != nil && primary.first == backup.first && primary.last == backup.last &&
			primary.guid == backup.guid && primary.stride == backup.stride && bytes.Equal(primary.entries, backup.entries) {
			result.BackupGPT = "MATCHED"
		}
		return result, inspectPartitionSignatures(r, result.Partitions)
	}
	if signature := imageSignature(h); signature == "ANDROID_SPARSE" {
		result.Layout = "ANDROID_SPARSE_SIGNATURE"
		return result, nil
	} else if signature != "" {
		result.Layout, result.Signature = "FILESYSTEM_SIGNATURE", signature
		return result, nil
	}
	if parts := mbrPartitions(h, size); len(parts) != 0 {
		result.Layout, result.SectorSize, result.Partitions = "MBR", 512, parts
		return result, inspectPartitionSignatures(r, result.Partitions)
	}
	return result, nil
}

func inspectPartitionSignatures(r io.ReaderAt, parts []DiskPartition) error {
	for i := range parts {
		var header [1082]byte
		read := header[:min(parts[i].Size, int64(len(header)))]
		if _, err := r.ReadAt(read, parts[i].Offset); err != nil {
			return err
		}
		parts[i].Signature = imageSignature(read)
	}
	return nil
}

func imageSignature(h []byte) string {
	switch {
	case len(h) >= 4 && binary.LittleEndian.Uint32(h) == 0xed26ff3a:
		return "ANDROID_SPARSE"
	case len(h) >= 36 && string(h[32:36]) == "NXSB":
		return "APFS"
	case len(h) >= 1028 && binary.LittleEndian.Uint32(h[1024:]) == 0xf2f52010:
		return "F2FS"
	case len(h) >= 1082 && binary.LittleEndian.Uint16(h[1080:]) == 0xef53:
		return "EXT_FAMILY"
	case len(h) >= 512 && h[510] == 0x55 && h[511] == 0xaa &&
		(string(h[82:90]) == "FAT32   " || string(h[54:62]) == "FAT16   " || string(h[54:62]) == "FAT12   "):
		return "FAT"
	}
	return ""
}

// Only the four primary records with 512-byte sectors are reviewed. An
// extended record describes its enclosing range, not the logical drives in it.
func mbrPartitions(h []byte, size int64) []DiskPartition {
	const sector int64 = 512
	if len(h) < int(sector) || size%sector != 0 || h[510] != 0x55 || h[511] != 0xaa {
		return nil
	}
	parts := []DiskPartition{}
	for index := range 4 {
		e := h[446+16*index:][:16]
		kind := e[4]
		start := int64(binary.LittleEndian.Uint32(e[8:]))
		length := int64(binary.LittleEndian.Uint32(e[12:]))
		if (e[0] != 0 && e[0] != 0x80) || kind == 0xee {
			return nil
		}
		if kind == 0 && start == 0 && length == 0 {
			continue
		}
		if kind == 0 || start < 1 || length < 1 || start+length > size/sector {
			return nil
		}
		parts = append(parts, DiskPartition{Index: index + 1, Offset: start * sector, Size: length * sector, MBRType: kind})
	}
	return nonOverlappingPartitions(parts)
}

type gptTable struct {
	first, last uint64
	guid        [16]byte
	stride      int
	entries     []byte
}

func readGPT(r io.ReaderAt, sector int64, current, alternate uint64) (*gptTable, error) {
	h := make([]byte, sector)
	if _, err := r.ReadAt(h, int64(current)*sector); err != nil {
		return nil, err
	}
	u := binary.LittleEndian
	headerSize := u.Uint32(h[12:])
	if string(h[:8]) != "EFI PART" || u.Uint32(h[8:]) != 0x10000 || headerSize < 92 || int64(headerSize) > sector ||
		u.Uint32(h[20:]) != 0 || u.Uint64(h[24:]) != current || u.Uint64(h[32:]) != alternate {
		return nil, nil
	}
	expectedCRC := u.Uint32(h[16:])
	clear(h[16:20])
	if crc32.ChecksumIEEE(h[:headerSize]) != expectedCRC {
		return nil, nil
	}
	first, last, array := u.Uint64(h[40:]), u.Uint64(h[48:]), u.Uint64(h[72:])
	count, stride := uint64(u.Uint32(h[80:])), uint64(u.Uint32(h[84:]))
	diskEnd := max(current, alternate)
	if first < 3 || last < first || last >= diskEnd || count == 0 || count > 4096 || stride < 128 ||
		stride > 1024 || stride&(stride-1) != 0 || array < 2 || array >= diskEnd {
		return nil, nil
	}
	blocks := (count*stride + uint64(sector) - 1) / uint64(sector)
	if (current == 1 && array+blocks > first) || (current != 1 && (array <= last || array+blocks > current)) {
		return nil, nil
	}
	entries := make([]byte, count*stride)
	if _, err := r.ReadAt(entries, int64(array)*sector); err != nil {
		return nil, err
	}
	if crc32.ChecksumIEEE(entries) != u.Uint32(h[88:]) {
		return nil, nil
	}
	return &gptTable{first: first, last: last, guid: [16]byte(h[56:72]), stride: int(stride), entries: entries}, nil
}

func gptPartitions(g *gptTable, sector int64) []DiskPartition {
	var zero [16]byte
	seen := make(map[[16]byte]bool)
	partitions := []DiskPartition{}
	for i, slot := 0, 1; i < len(g.entries); i, slot = i+g.stride, slot+1 {
		e := g.entries[i : i+g.stride]
		if [16]byte(e[:16]) == zero {
			continue
		}
		first, last := binary.LittleEndian.Uint64(e[32:]), binary.LittleEndian.Uint64(e[40:])
		id := [16]byte(e[16:32])
		if first < g.first || last > g.last || first > last || id == zero || seen[id] {
			return nil
		}
		seen[id] = true
		var name []uint16
		for offset := 56; offset < 128; offset += 2 {
			ch := binary.LittleEndian.Uint16(e[offset:])
			if ch == 0 {
				break
			}
			name = append(name, ch)
		}
		safe := strings.Map(func(ch rune) rune {
			if unicode.IsControl(ch) || unicode.Is(unicode.Cf, ch) {
				return unicode.ReplacementChar
			}
			return ch
		}, string(utf16.Decode(name)))
		var guid [16]byte
		copy(guid[:], e[:16])
		slices.Reverse(guid[0:4])
		slices.Reverse(guid[4:6])
		slices.Reverse(guid[6:8])
		encoded := hex.EncodeToString(guid[:])
		kind := strings.Join([]string{encoded[:8], encoded[8:12], encoded[12:16], encoded[16:20], encoded[20:]}, "-")
		partitions = append(partitions, DiskPartition{Index: slot, Offset: int64(first) * sector, Size: int64(last-first+1) * sector, Type: kind, Name: safe})
	}
	return nonOverlappingPartitions(partitions)
}

func nonOverlappingPartitions(partitions []DiskPartition) []DiskPartition {
	slices.SortFunc(partitions, func(a, b DiskPartition) int { return cmp.Compare(a.Offset, b.Offset) })
	var end int64
	for _, p := range partitions {
		if p.Offset < end {
			return nil
		}
		end = p.Offset + p.Size
	}
	return partitions
}
