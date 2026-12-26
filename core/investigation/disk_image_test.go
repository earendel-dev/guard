package investigation

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/vault"
)

func TestDiskImageInventoryCase(t *testing.T) {
	for _, tc := range []struct {
		name, layout, backup string
		mutate               func([]byte)
	}{
		{name: "verified", layout: "GPT", backup: "MATCHED"},
		{name: "bad-primary-crc", layout: "UNVERIFIED_GPT", mutate: func(image []byte) { image[1024] ^= 0x80 }},
		{name: "missing-backup", layout: "GPT", backup: "MISSING_OR_MISMATCHED", mutate: func(image []byte) { clear(image[len(image)-512:]) }},
		{name: "competing-sector-size", layout: "AMBIGUOUS_GPT", mutate: func(image []byte) { copy(image[4096:], "EFI PART") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The backup is in a different authenticated chunk from the primary.
			image := syntheticDiskGPT(vault.BackupChunkSize + 512*128)
			if tc.mutate != nil {
				tc.mutate(image)
			}
			dir := t.TempDir()
			path := filepath.Join(dir, "selected.img")
			if err := os.WriteFile(path, image, 0600); err != nil {
				t.Fatal(err)
			}
			c := Config{EvidenceRoot: filepath.Join(dir, "cases"), KeyRoot: filepath.Join(dir, "keys")}
			if _, _, err := PreserveBackup(t.Context(), c, path, vault.DiskImage, false); err == nil {
				t.Fatal("missing consent accepted")
			}
			report, casePath, err := PreserveBackup(t.Context(), c, path, vault.DiskImage, true)
			if err != nil || !report.Acquisition.Saved.Complete || report.Conclusion != "INCONCLUSIVE" || len(report.Findings) != 0 {
				t.Fatalf("wrong assessment of saved disk: %+v, %v", report, err)
			}
			if report.Checks[0].ID != "backup-content-analysis" || report.Checks[0].Status != "NOT_RUN" {
				t.Fatal("disk headers were reported as file analysis")
			}
			key := filepath.Join(c.KeyRoot, report.CaseID+".key")
			v, err := vault.Open(casePath, key)
			if err != nil {
				t.Fatal(err)
			}
			data, err := v.ReadVerified(diskImageInventoryArtifact)
			var inventory acquisition.DiskImageInventory
			if err != nil || json.Unmarshal(data, &inventory) != nil || inventory.Layout != tc.layout || inventory.BackupGPT != tc.backup ||
				inventory.SourceSize != int64(len(image)) || inventory.SourceSHA256 != report.Acquisition.Saved.OriginalSHA256 {
				t.Fatalf("wrong signed inventory: %+v %v", inventory, err)
			}
			if tc.layout == "GPT" && (len(inventory.Partitions) != 1 || inventory.Partitions[0].Offset != 40*512 || inventory.Partitions[0].Size != 8*512 || inventory.Partitions[0].Name != "data") {
				t.Fatalf("wrong partitions: %+v", inventory.Partitions)
			}
			if tc.layout != "GPT" && len(inventory.Partitions) != 0 {
				t.Fatal("unverified partition range published")
			}
			if tc.name == "verified" {
				dest := filepath.Join(dir, "restored")
				if _, err := vault.RestoreBackup(t.Context(), casePath, key, dest, true); err != nil {
					t.Fatal(err)
				}
				got, err := os.ReadFile(filepath.Join(dest, "original-image.img"))
				if err != nil || !bytes.Equal(got, image) {
					t.Fatal("restored image changed", err)
				}
			}
		})
	}
}

func syntheticDiskGPT(size int) []byte {
	u := binary.LittleEndian
	const sector = 512
	image := make([]byte, size)
	end := uint64(size/sector - 1)
	entries := make([]byte, 128*128)
	entries[0], entries[16] = 1, 2
	u.PutUint64(entries[32:], 40)
	u.PutUint64(entries[40:], 47)
	for i, ch := range "data" {
		u.PutUint16(entries[56+i*2:], uint16(ch))
	}
	for _, table := range []struct{ section, alternate, array uint64 }{{1, end, 2}, {end, 1, end - 32}} {
		h := image[table.section*sector:][:sector]
		copy(h, "EFI PART")
		u.PutUint32(h[8:], 0x10000)
		u.PutUint32(h[12:], 92)
		u.PutUint64(h[24:], table.section)
		u.PutUint64(h[32:], table.alternate)
		u.PutUint64(h[40:], 34)
		u.PutUint64(h[48:], end-33)
		h[56] = 3
		u.PutUint64(h[72:], table.array)
		u.PutUint32(h[80:], 128)
		u.PutUint32(h[84:], 128)
		u.PutUint32(h[88:], crc32.ChecksumIEEE(entries))
		u.PutUint32(h[16:], crc32.ChecksumIEEE(h[:92]))
		copy(image[table.array*sector:], entries)
	}
	return image
}
