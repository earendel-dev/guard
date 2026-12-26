package integrity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type copyWriter func([]byte) (int, error)

func (w copyWriter) Write(data []byte) (int, error) { return w(data) }

func TestVerifiedCopyCompleteAndRejectedInputs(t *testing.T) {
	data := bytes.Repeat([]byte("reviewed component\x00"), 13000)
	path := filepath.Join(t.TempDir(), "component")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	expected := hex.EncodeToString(sum[:])
	var destination bytes.Buffer
	sample, err := CopyVerified(context.Background(), path, expected, int64(len(data)), &destination)
	if err != nil || sample.SHA256 != expected || sample.Size != int64(len(data)) || !bytes.Equal(destination.Bytes(), data) {
		t.Fatal("complete private snapshot did not match", sample, err)
	}
	for _, test := range []struct {
		name, hash string
		limit      int64
	}{
		{"wrong digest", strings.Repeat("0", 64), int64(len(data))},
		{"uppercase digest", strings.ToUpper(expected), int64(len(data))},
		{"invalid hex", strings.Repeat("z", 64), int64(len(data))},
		{"missing pin", "", int64(len(data))},
		{"over limit", expected, int64(len(data) - 1)},
		{"negative limit", expected, -1},
		{"excessive limit", expected, 257 << 20},
	} {
		t.Run(test.name, func(t *testing.T) {
			if sample, err := CopyVerified(context.Background(), path, test.hash, test.limit, io.Discard); err == nil || sample.SHA256 != "" {
				t.Fatal("failed copy published a verified identity", sample, err)
			}
		})
	}
	if _, err := CopyVerified(context.Background(), path, expected, int64(len(data)), nil); err == nil {
		t.Fatal("nil destination accepted")
	}
}

func TestVerifiedCopyCancellationAndWriterFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "component")
	data := bytes.Repeat([]byte("x"), 256<<10)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	expected, err := Digest(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	writer := copyWriter(func(chunk []byte) (int, error) {
		calls++
		cancel()
		return len(chunk), nil
	})
	if _, err := CopyVerified(ctx, path, expected, 1<<20, writer); !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatal("cancellation did not stop between bounded reads", calls, err)
	}
	if _, err := CopyVerified(ctx, filepath.Join(t.TempDir(), "missing"), expected, 1<<20, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled copy attempted a new file read", err)
	}
	want := errors.New("synthetic destination failure")
	if _, err := CopyVerified(context.Background(), path, expected, 1<<20, copyWriter(func([]byte) (int, error) { return 0, want })); !errors.Is(err, want) {
		t.Fatal("destination failure lost", err)
	}
	if _, err := CopyVerified(context.Background(), path, expected, 1<<20, copyWriter(func([]byte) (int, error) { return 0, nil })); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("short destination write accepted", err)
	}
}

func TestVerifiedCopyRejectsChangesDuringCopy(t *testing.T) {
	for _, mutation := range []string{"replace same bytes", "change metadata", "grow source"} {
		t.Run(mutation, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "component")
			data := bytes.Repeat([]byte("pinned"), 20000)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			expected, err := Digest(path)
			if err != nil {
				t.Fatal(err)
			}
			changed := false
			writer := copyWriter(func(chunk []byte) (int, error) {
				if !changed {
					changed = true
					switch mutation {
					case "replace same bytes":
						if err := os.Rename(path, path+".old"); err != nil {
							t.Fatal(err)
						}
						err = os.WriteFile(path, data, 0600)
					case "change metadata":
						stamp := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
						err = os.Chtimes(path, stamp, stamp)
					case "grow source":
						var file *os.File
						file, err = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
						if err == nil {
							_, err = file.Write([]byte("changed"))
							file.Close()
						}
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				return len(chunk), nil
			})
			if sample, err := CopyVerified(context.Background(), path, expected, int64(len(data)), writer); err == nil || sample.SHA256 != "" {
				t.Fatal("raced source published a valid snapshot", sample, err)
			}
		})
	}
}
