package acquisition

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"testing"
)

func TestAndroidSparseLogicalBytesAndChecksum(t *testing.T) {
	var raw bytes.Buffer
	for _, item := range []any{uint32(0xed26ff3a), uint16(1), uint16(0), uint16(28), uint16(12), uint32(4), uint32(4), uint32(4), uint32(0)} {
		if err := binary.Write(&raw, binary.LittleEndian, item); err != nil {
			t.Fatal(err)
		}
	}
	want := []byte("abcdefgh1234\x00\x00\x00\x00")
	checksum := binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE(want))
	writeChunk := func(kind uint16, blocks uint32, data []byte) {
		t.Helper()
		for _, value := range []any{kind, uint16(0), blocks, uint32(12 + len(data))} {
			if err := binary.Write(&raw, binary.LittleEndian, value); err != nil {
				t.Fatal(err)
			}
		}
		raw.Write(data)
	}
	writeChunk(sparseRaw, 2, []byte("abcdefgh"))
	writeChunk(sparseFill, 1, []byte("1234"))
	writeChunk(sparseDontCare, 1, nil)
	writeChunk(sparseCRC, 0, checksum)
	open := func(data []byte) (*AndroidSparseImage, error) {
		return OpenAndroidSparseImage(t.Context(), bytes.NewReader(data), int64(len(data)))
	}
	image, err := open(raw.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	for offset := range want {
		out := make([]byte, len(want))
		n, err := image.ReadAt(out, int64(offset))
		if offset == 0 && err != nil || offset != 0 && err != io.EOF || !bytes.Equal(out[:n], want[offset:]) {
			t.Fatalf("logical bytes at %d: %x, %v", offset, out[:n], err)
		}
	}
	for name, corrupt := range map[string]func([]byte) []byte{
		"truncated": func(b []byte) []byte { return b[:len(b)-1] },
		"trailing":  func(b []byte) []byte { return append(b, 1) },
		"checksum":  func(b []byte) []byte { b[len(b)-1] ^= 1; return b },
		"geometry":  func(b []byte) []byte { b[16] ^= 1; return b },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := open(corrupt(bytes.Clone(raw.Bytes()))); err == nil {
				t.Fatal("damaged sparse image was admitted")
			}
		})
	}
}
