package acquisition

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"

	"github.com/earendel-dev/guard/core/vault"
)

func writeFixtureZIP(t *testing.T, path string, names []string, contents map[string][]byte, symlink bool) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	writer.SetComment("Preserve original ZIP metadata")
	for _, name := range names {
		header := &zip.FileHeader{Name: name, Method: zip.Store}
		if symlink {
			header.SetMode(os.ModeSymlink | 0777)
		}
		stream, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = stream.Write(contents[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	data := buffer.Bytes()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), data...)
}

func TestZIPPreservesOriginalContainerAndEveryMember(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("sealed Linux input required")
	}
	root := t.TempDir()
	source := filepath.Join(root, "capture.zip")
	contents := map[string][]byte{"capture/packages.json": []byte("[]"), "capture/unknown.bin": {0, 255, 128, 0}}
	names := []string{"capture/packages.json", "capture/unknown.bin"}
	sort.Strings(names)
	var hashes bytes.Buffer
	for _, name := range names {
		fmt.Fprintf(&hashes, "%s,%x\n", name, sha256.Sum256(contents[name]))
	}
	contents["capture/hashes.csv"] = hashes.Bytes()
	names = append(names, "capture/hashes.csv")
	original := writeFixtureZIP(t, source, names, contents, false)
	v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	imported, archive, err := CaptureAndroidQF(context.Background(), source, v)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	if !imported.Complete || imported.SourceIntegrity != "VERIFIED_HASH_RECORDS" || len(imported.Files) != len(contents) || imported.Container == nil || !imported.Container.Complete {
		t.Fatal("incomplete ZIP integrity record", imported)
	}
	var reconstructed bytes.Buffer
	for _, name := range imported.Container.Chunks {
		data, err := v.Read(name)
		if err != nil {
			t.Fatal(err)
		}
		reconstructed.Write(data)
	}
	if !bytes.Equal(reconstructed.Bytes(), original) {
		t.Fatal("original archive metadata or bytes lost")
	}
	for _, file := range imported.Files {
		data, err := v.Read(file.Artifact)
		if err != nil || !bytes.Equal(data, contents[file.Path]) {
			t.Fatal("input member changed or omitted", file.Path, err)
		}
	}
	after, _ := os.ReadFile(source)
	if !bytes.Equal(after, original) {
		t.Fatal("source archive modified")
	}
}

func TestZIPRejectsHostileMemberNamesAndLinks(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("sealed Linux input required")
	}
	for _, test := range []struct {
		names []string
		link  bool
	}{
		{[]string{"../escape"}, false}, {[]string{"/absolute"}, false}, {[]string{"a\\b"}, false},
		{[]string{"a", "a"}, false}, {[]string{"a", "a/child"}, false}, {[]string{"A", "a"}, false}, {[]string{"link"}, true},
	} {
		root := t.TempDir()
		source := filepath.Join(root, "capture.zip")
		contents := map[string][]byte{}
		for _, name := range test.names {
			contents[name] = []byte("inert")
		}
		writeFixtureZIP(t, source, test.names, contents, test.link)
		v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
		if err != nil {
			t.Fatal(err)
		}
		imported, archive, err := CaptureAndroidQF(context.Background(), source, v)
		if err == nil || archive != nil || imported.Complete {
			t.Fatal("hostile ZIP accepted", test.names, err)
		}
		for _, entry := range v.Entries {
			if entry.Name != "qf.zip.0000.bin" {
				t.Fatal("unsafe member materialized", entry.Name)
			}
		}
	}
}

func TestZIPRejectsCRCAndDirectoryContradictions(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("sealed Linux input required")
	}
	for _, kind := range []string{"crc", "count", "size", "offset"} {
		root := t.TempDir()
		source := filepath.Join(root, "capture.zip")
		marker := []byte("INERT_ZIP_CRC_FIXTURE")
		data := writeFixtureZIP(t, source, []string{"sample.bin"}, map[string][]byte{"sample.bin": marker}, false)
		end := bytes.LastIndex(data, []byte{'P', 'K', 5, 6})
		switch kind {
		case "crc":
			data[bytes.Index(data, marker)] ^= 1
		case "count":
			binary.LittleEndian.PutUint16(data[end+8:end+10], 2)
			binary.LittleEndian.PutUint16(data[end+10:end+12], 2)
		case "size":
			binary.LittleEndian.PutUint32(data[end+12:end+16], 8<<20)
		case "offset":
			binary.LittleEndian.PutUint32(data[end+16:end+20], 0xffffffff)
		}
		os.WriteFile(source, data, 0600)
		v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
		if err != nil {
			t.Fatal(err)
		}
		imported, archive, err := CaptureAndroidQF(context.Background(), source, v)
		if err == nil || archive != nil || imported.Complete {
			t.Fatal("malformed ZIP accepted", kind, err)
		}
	}
}

func TestReplayRejectsContainerAndLogicalFileDisagreement(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("sealed Linux input required")
	}
	root := t.TempDir()
	source := filepath.Join(root, "capture.zip")
	writeFixtureZIP(t, source, []string{"data.bin"}, map[string][]byte{"data.bin": []byte("ORIGINAL_INPUT")}, false)
	v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	imported, archive, err := CaptureAndroidQF(context.Background(), source, v)
	if err != nil {
		t.Fatal(err)
	}
	archive.Close()
	forged := bytes.Repeat([]byte("X"), int(imported.Files[0].Size))
	sum := sha256.Sum256(forged)
	if err = v.Put("forged.bin", forged); err != nil {
		t.Fatal(err)
	}
	imported.Files[0].Artifact = "forged.bin"
	imported.Files[0].SHA256 = fmt.Sprintf("%x", sum)
	if snapshot, err := SnapshotImported(context.Background(), &imported, v); err == nil {
		snapshot.Close()
		t.Fatal("replay trusted forged logical files despite contradictory original container")
	}
}

func TestExpandedAndroidQFStreamsZIPAndReplay(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("AndroidQF analysis requires Linux amd64")
	}
	root := t.TempDir()
	path := filepath.Join(root, "capture.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	originalHash := sha256.New()
	zipWriter := zip.NewWriter(io.MultiWriter(f, originalHash))
	member, err := zipWriter.CreateHeader(&zip.FileHeader{Name: "app.apk", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	const sizeMiB = 165
	block := make([]byte, 1<<20)
	for i := range sizeMiB {
		block[0] = byte(i)
		if _, err := member.Write(block); err != nil {
			t.Fatal(err)
		}
	}
	if err := zipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(root, "keys")
	v, err := vault.New(filepath.Join(root, "cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	last := map[string]int64{}
	expected := map[string]int64{}
	ctx := WithAndroidQFProgress(t.Context(), func(phase string, done, total int64) {
		if done < last[phase] || done > total {
			t.Fatalf("invalid %s progress: %d of %d", phase, done, total)
		}
		last[phase], expected[phase] = done, total
	})
	imported, archive, err := CaptureExpandedAndroidQF(ctx, path, v)
	if archive != nil {
		archive.Close()
		t.Fatal("large ZIP was copied into an in-memory analysis archive")
	}
	if err != nil || !imported.Complete || imported.TotalBytes != sizeMiB<<20 ||
		imported.Container == nil || !imported.Container.Complete || imported.Container.SHA256 != fmt.Sprintf("%x", originalHash.Sum(nil)) ||
		len(imported.Container.Chunks) <= 5 {
		t.Fatalf("large ZIP import incomplete: files %d, bytes %d, %v", len(imported.Files), imported.TotalBytes, err)
	}
	for phase, want := range map[string]int64{
		"SAVING_ANDROIDQF_ZIP": imported.Container.Size, "VERIFYING_ANDROIDQF": imported.Container.Size,
		"SAVING_ANDROIDQF": imported.TotalBytes,
	} {
		if last[phase] != want || expected[phase] != want {
			t.Fatalf("wrong %s progress: %d of %d, expected %d", phase, last[phase], expected[phase], want)
		}
	}
	imported.Format = FormatAndroidQF
	metadata, err := json.Marshal(imported)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(imported.InventoryArtifact(), metadata); err != nil {
		t.Fatal(err)
	}
	if _, err = v.Finalize(); err != nil {
		t.Fatal(err)
	}
	opened, err := vault.OpenContext(t.Context(), v.Root, filepath.Join(keys, v.ID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := SnapshotImported(t.Context(), &imported, opened); err != nil || replay != nil {
		if replay != nil {
			replay.Close()
		}
		t.Fatalf("large ZIP replay failed: %v", err)
	}
	destination := filepath.Join(root, "reconstructed")
	receipt, err := vault.RestoreBackup(t.Context(), v.Root, filepath.Join(keys, v.ID+".key"), destination, true)
	if err != nil || receipt.Status != "COMPLETE" || receipt.SHA256 != imported.Container.SHA256 {
		t.Fatalf("original ZIP recovery failed: %+v, %v", receipt, err)
	}
	imported.Container.Chunks[0], imported.Container.Chunks[1] = imported.Container.Chunks[1], imported.Container.Chunks[0]
	if replay, err := SnapshotImported(t.Context(), &imported, opened); err == nil || replay != nil {
		if replay != nil {
			replay.Close()
		}
		t.Fatal("replay accepted rearranged container chunks")
	}
}

func TestBoundedZIPDirectoryAcceptsOptionalZIP64Records(t *testing.T) {
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	if _, err := writer.Create("fixture"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	original := archive.Bytes()
	endIndex := len(original) - 22
	end := original[endIndex:]
	order := binary.LittleEndian
	var wide [76]byte
	order.PutUint32(wide[:], 0x06064b50)
	order.PutUint64(wide[4:], 44)
	order.PutUint64(wide[24:], 1)
	order.PutUint64(wide[32:], 1)
	order.PutUint64(wide[40:], uint64(order.Uint32(end[12:])))
	order.PutUint64(wide[48:], uint64(order.Uint32(end[16:])))
	order.PutUint32(wide[56:], 0x07064b50)
	order.PutUint64(wide[64:], uint64(endIndex))
	order.PutUint32(wide[72:], 1)
	extended := append(append(append([]byte(nil), original[:endIndex]...), wide[:]...), end...)
	if files, err := readZIPMembers(bytes.NewReader(extended), int64(len(extended)), true); err != nil || len(files) != 1 {
		t.Fatalf("valid ZIP64 with matching classic fields failed: %v", err)
	}
}
