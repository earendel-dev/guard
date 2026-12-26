//go:build linux

package integrity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRacedFIFOIsRejectedWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "component")
	if err := os.WriteFile(path, []byte("regular original"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		file, _, err := openPinned(path, info, 1024)
		if file != nil {
			file.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO replacement was read as a regular component")
		}
	case <-time.After(time.Second):
		// Unblock a regressed blocking open before reporting failure; only this synthetic FIFO is touched.
		fd, err := unix.Open(path, unix.O_WRONLY|unix.O_NONBLOCK, 0)
		if err == nil {
			unix.Close(fd)
		}
		t.Fatal("component open blocked after FIFO replacement")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := SampleFile(ctx, path); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled digest attempted a read", err)
	}
}
