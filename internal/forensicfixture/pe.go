// Package forensicfixture provides inert byte fixtures for engine integration tests.
package forensicfixture

import "encoding/binary"

// PE returns a minimal data-only PE32 fixture. Tests must never execute it.
func PE(marker string) []byte {
	data := make([]byte, 0x400)
	copy(data, "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:], 0x80)
	copy(data[0x80:], []byte{'P', 'E', 0, 0})
	header := data[0x84:]
	binary.LittleEndian.PutUint16(header, 0x14c)
	binary.LittleEndian.PutUint16(header[2:], 1)
	binary.LittleEndian.PutUint16(header[16:], 224)
	binary.LittleEndian.PutUint16(header[18:], 0x102)
	optional := data[0x98:]
	binary.LittleEndian.PutUint16(optional, 0x10b)
	binary.LittleEndian.PutUint32(optional[28:], 0x400000)
	binary.LittleEndian.PutUint32(optional[32:], 0x1000)
	binary.LittleEndian.PutUint32(optional[36:], 0x200)
	binary.LittleEndian.PutUint32(optional[56:], 0x2000)
	binary.LittleEndian.PutUint32(optional[60:], 0x200)
	binary.LittleEndian.PutUint16(optional[68:], 3)
	binary.LittleEndian.PutUint32(optional[92:], 16)
	section := data[0x178:]
	copy(section, ".rdata")
	binary.LittleEndian.PutUint32(section[8:], 0x200)
	binary.LittleEndian.PutUint32(section[12:], 0x1000)
	binary.LittleEndian.PutUint32(section[16:], 0x200)
	binary.LittleEndian.PutUint32(section[20:], 0x200)
	binary.LittleEndian.PutUint32(section[36:], 0x40000040)
	copy(data[0x220:], marker)
	return data
}
