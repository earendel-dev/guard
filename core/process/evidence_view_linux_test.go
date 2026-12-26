//go:build linux && amd64

package process

import (
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
)

type sparseAPKSource struct {
	size int64
}

func (s sparseAPKSource) ReadAt(dst []byte, offset int64) (int, error) {
	if offset == 0 {
		return 0, errors.New("test read failure")
	}
	n := min(int64(len(dst)), s.size-offset)
	clear(dst[:n])
	if offset+n == s.size {
		dst[n-1] = 'G'
	}
	return int(n), nil
}

func TestAPKViewRandomAccessAndReadFailure(t *testing.T) {
	const size = 500 << 30
	released := false
	archive, err := NewWholeAPKFile(t.Context(), size, strings.Repeat("0", 64), sparseAPKSource{size}, func() { released = true })
	if err != nil {
		if os.Getenv("GUARD_REQUIRE_APK_VIEW") == "1" {
			t.Fatal(err)
		}
		t.Skipf("FUSE unavailable: %v", err)
	}
	view := archive.view
	t.Cleanup(func() {
		if err := archive.Close(); err != nil {
			t.Error(err)
		}
		if !released {
			t.Error("source was not released")
		}
	})
	f, err := os.Open(view.path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() != size || info.Mode().Perm() != 0400 {
		t.Fatalf("incorrect virtual input: %v, %v", info, err)
	}
	if write, err := os.OpenFile(view.path, os.O_WRONLY, 0); err == nil {
		write.Close()
		t.Fatal("kernel accepted a write to the evidence view")
	}
	data := make([]byte, 2)
	if n, err := f.ReadAt(data, size-1); err != io.EOF || n != 1 || data[0] != 'G' {
		t.Fatalf("tail read: %d, %v, %q", n, err, data)
	}
	if _, err = f.ReadAt(data[:1], 0); !errors.Is(err, syscall.EIO) || view.err() == nil {
		t.Fatalf("failed read was not visible in kernel and Guard: %v, %v", err, view.err())
	}
}
