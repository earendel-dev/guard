//go:build linux && amd64

package process

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
	"golang.org/x/sys/unix"
)

func TestSealedComponentRetainsReviewedBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reviewed-component")
	data := bytes.Repeat([]byte("reviewed-byte-sequence\x00"), 12000)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	hash, err := integrity.Digest(path)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := sealedComponent(context.Background(), path, hash, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	if err := os.WriteFile(path, []byte("unreviewed replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(snapshot)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("host replacement changed the retained component", err)
	}
	if _, err := snapshot.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("sealed component remained writable")
	}
	if err := snapshot.Truncate(0); err == nil {
		t.Fatal("sealed component could be resized")
	}
	seals, err := unix.FcntlInt(snapshot.Fd(), unix.F_GET_SEALS, 0)
	want := unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	if err != nil || seals&want != want {
		t.Fatal("incomplete kernel seals", seals, err)
	}
}

func TestSealedComponentRefusesUnsafeAndCancelledInputs(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "regular")
	if err := os.WriteFile(path, []byte("reviewed"), 0600); err != nil {
		t.Fatal(err)
	}
	hash, err := integrity.Digest(path)
	if err != nil {
		t.Fatal(err)
	}
	link, fifo := filepath.Join(root, "link"), filepath.Join(root, "fifo")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{link, fifo, root, "relative", filepath.Join(root, "missing")} {
		t.Run(filepath.Base(source), func(t *testing.T) {
			done := make(chan error, 1)
			go func() {
				file, err := sealedComponent(context.Background(), source, hash, 1<<20)
				if file != nil {
					file.Close()
				}
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("unsafe component accepted")
				}
			case <-time.After(time.Second):
				t.Fatal("component open blocked")
			}
		})
	}
	if file, err := sealedComponent(context.Background(), path, strings.Repeat("0", 64), 1<<20); err == nil || file != nil {
		t.Fatal("wrong digest published a descriptor", err)
	}
	if file, err := sealedComponent(context.Background(), path, hash, 1); err == nil || file != nil {
		t.Fatal("oversized component published a descriptor", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if file, err := sealedComponent(ctx, path, hash, 1<<20); !errors.Is(err, context.Canceled) || file != nil {
		t.Fatal("cancelled snapshot published a descriptor", err)
	}
}

func TestPythonSandboxRequiresCallerInterpreterPin(t *testing.T) {
	profile, python := sandboxFixture(t)
	script := sandboxScript(t, "print('unreachable')")
	hash := pythonPin(t, script)
	for _, pin := range []string{"", strings.Repeat("0", 64)} {
		out := RunPythonSandbox(context.Background(), profile, python, pin, script, hash, nil, PythonLimits{128, 1, 1024, 5 * time.Second})
		if out.Err == nil || len(out.Output) != 0 {
			t.Fatal("missing or mismatched interpreter pin reached a worker", out.Err, string(out.Output))
		}
	}
}
