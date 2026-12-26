package acquisition

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestLegacyDiskImagePrimaryRangesAndSignatures(t *testing.T) {
	image := make([]byte, 32*512)
	image[510], image[511] = 0x55, 0xaa
	u := binary.LittleEndian
	image[450], image[466] = 0x83, 0x0f
	u.PutUint32(image[454:], 4)
	u.PutUint32(image[458:], 8)
	u.PutUint32(image[470:], 16)
	u.PutUint32(image[474:], 16)
	u.PutUint16(image[4*512+1080:], 0xef53)
	got, err := readDiskImage(bytes.NewReader(image), int64(len(image)))
	if err != nil || got.Layout != "MBR" || got.SectorSize != 512 || len(got.Partitions) != 2 {
		t.Fatalf("wrong MBR inventory: %+v, %v", got, err)
	}
	if got.Partitions[0].Offset != 4*512 || got.Partitions[0].Size != 8*512 || got.Partitions[0].Signature != "EXT_FAMILY" ||
		got.Partitions[1].Offset != 16*512 || got.Partitions[1].MBRType != 0x0f || got.Partitions[1].Signature != "" {
		t.Fatalf("wrong primary ranges or hints: %+v", got.Partitions)
	}
	for _, invalid := range []struct {
		name   string
		change func([]byte)
	}{
		{"overlap", func(image []byte) { u.PutUint32(image[470:], 10) }},
		{"outside-image", func(image []byte) { u.PutUint32(image[474:], 17) }},
		{"protective-gpt", func(image []byte) { image[450] = 0xee }},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			modified := bytes.Clone(image)
			invalid.change(modified)
			got, err := readDiskImage(bytes.NewReader(modified), int64(len(modified)))
			if err != nil || got.Layout != "UNKNOWN" || len(got.Partitions) > 0 {
				t.Fatalf("unverified partition ranges published: %+v, %v", got, err)
			}
		})
	}
}
