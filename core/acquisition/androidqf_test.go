package acquisition

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/earendel-dev/guard/core/vault"
)

func TestRelativeInputPaths(t *testing.T) {
	for _, name := range []string{"a.txt", "capture/packages.json", "sub dir/binary.bin"} {
		if !ValidRelativePath(name) {
			t.Fatal(name)
		}
	}
	for _, name := range []string{".", "../escape", "/absolute", "a/../b", "a\\b", "a:b", "a\x00b", "a\nb", "a/./b", "trailing.", "trailing "} {
		if ValidRelativePath(name) {
			t.Fatal("unsafe path accepted", name)
		}
	}
}

func TestCaptureAllFilesAndRejectSymlinks(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("sealed evidence archive requires Linux amd64")
	}
	root := t.TempDir()
	source := filepath.Join(root, "source")
	os.Mkdir(source, 0700)
	inputs := map[string][]byte{"packages.json": []byte("[]"), "unknown.bin": {0, 255, 128, 1}}
	for name, data := range inputs {
		if err := os.WriteFile(filepath.Join(source, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	imported, archive, err := CaptureAndroidQF(context.Background(), source, v)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	if !imported.Complete || len(imported.Files) != len(inputs) || len(imported.ArchiveSHA256) != 64 {
		t.Fatal(imported)
	}
	for _, file := range imported.Files {
		data, err := v.Read(file.Artifact)
		if err != nil || string(data) != string(inputs[file.Path]) {
			t.Fatal("source omitted or bytes changed", file.Path, err)
		}
	}
	if err = os.Symlink(filepath.Join(root, "outside"), filepath.Join(source, "link")); err != nil {
		t.Fatal(err)
	}
	if _, archive, err = CaptureAndroidQF(context.Background(), source, v); err == nil {
		archive.Close()
		t.Fatal("symlink capture accepted")
	}
}

func TestOversizeSourceRejectedWhole(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	os.Mkdir(source, 0700)
	f, err := os.Create(filepath.Join(source, "large.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate((32 << 20) + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	imported, archive, err := CaptureAndroidQF(context.Background(), source, v)
	if err == nil || archive != nil || len(v.Entries) != 0 || imported.Complete {
		t.Fatal("oversized source sampled or copied", err)
	}
}

func TestExpandedAndroidQFPreservesBeyondOneGiB(t *testing.T) {
	if os.Getenv("GUARD_REQUIRE_BULK_APK") != "1" {
		t.Skip("requires space for a synthetic encrypted capture over 1 GiB")
	}
	root := t.TempDir()
	source := filepath.Join(root, "capture")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	const size = (1 << 30) + (8 << 20)
	path := filepath.Join(source, "source.apk")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	marker := []byte("GUARD_FIXTURE_END")
	if _, err := f.WriteAt(marker, size-int64(len(marker))); err != nil {
		t.Fatal(err)
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, io.NewSectionReader(f, 0, size)); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	imported, archive, err := CaptureExpandedAndroidQF(t.Context(), source, v)
	if archive != nil {
		archive.Close()
		t.Fatal("oversized snapshot unexpectedly copied into memory")
	}
	if err != nil || !imported.Complete || imported.TotalBytes != size || len(imported.Files) != 1 ||
		imported.Files[0].SHA256 != fmt.Sprintf("%x", digest.Sum(nil)) {
		t.Fatalf("whole collection not preserved: complete=%t files=%d bytes=%d, %v", imported.Complete, len(imported.Files), imported.TotalBytes, err)
	}
	if _, err := v.Finalize(); err != nil {
		t.Fatal(err)
	}
	opened, err := vault.OpenContext(t.Context(), v.Root, filepath.Join(root, "keys", v.ID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	imported.Format = FormatAndroidQF
	archive, err = SnapshotImported(t.Context(), &imported, opened)
	if archive != nil {
		archive.Close()
	}
	if err != nil || archive != nil {
		t.Fatalf("unable to verify the complete saved APK for replay: %v", err)
	}
}
