package forensicfixture

import (
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"hash/adler32"
)

// APK contains one inert, method-free DEX class definition. It is never installed
// or executed. All ZIP/DEX bytes are constructed as disposable synthetic input.
func APK(class string) []byte {
	name := []byte("L" + class + ";")
	data := append([]byte{byte(len(name))}, name...)
	data = append(data, 0)
	mapOffset := (152 + len(data) + 3) &^ 3
	dex := make([]byte, mapOffset+4+6*12)
	copy(dex, []byte("dex\n035\x00"))
	put := func(offset int, value uint32) { binary.LittleEndian.PutUint32(dex[offset:], value) }
	put(32, uint32(len(dex)))
	put(36, 112)
	put(40, 0x12345678)
	put(52, uint32(mapOffset))
	put(56, 1)
	put(60, 112)
	put(64, 1)
	put(68, 116)
	put(96, 1)
	put(100, 120)
	put(104, uint32(len(dex)-152))
	put(108, 152)
	put(112, 152)
	put(116, 0)
	put(120, 0)
	put(124, 1)
	put(128, 0xffffffff)
	put(136, 0xffffffff)
	copy(dex[152:], data)
	put(mapOffset, 6)
	for i, entry := range []struct {
		kind         uint16
		size, offset uint32
	}{{0, 1, 0}, {1, 1, 112}, {2, 1, 116}, {6, 1, 120}, {0x2002, 1, 152}, {0x1000, 1, uint32(mapOffset)}} {
		at := mapOffset + 4 + 12*i
		binary.LittleEndian.PutUint16(dex[at:], entry.kind)
		put(at+4, entry.size)
		put(at+8, entry.offset)
	}
	signature := sha1.Sum(dex[32:])
	copy(dex[12:32], signature[:])
	put(8, adler32.Checksum(dex[12:]))
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	for _, entry := range []struct {
		name string
		data []byte
	}{{"AndroidManifest.xml", []byte("inert fixture; manifest is not interpreted")}, {"classes.dex", dex}, {"assets/instructions.py", []byte(`raise RuntimeError("EVIDENCE_MUST_NOT_EXECUTE")`)}} {
		file, err := archive.Create(entry.name)
		if err != nil {
			panic(err)
		}
		if _, err = file.Write(entry.data); err != nil {
			panic(err)
		}
	}
	if err := archive.Close(); err != nil {
		panic(err)
	}
	return buffer.Bytes()
}
