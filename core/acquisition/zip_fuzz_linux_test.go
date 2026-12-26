//go:build linux && amd64

package acquisition

import (
	"archive/zip"
	"context"
	"github.com/earendel-dev/guard/core/process"
	"io"
	"testing"
)

func FuzzZIPDirectory(f *testing.F) {
	f.Add([]byte("not a ZIP"))
	f.Add([]byte{'P', 'K', 5, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}
		archive, err := process.NewEvidenceArchive(context.Background(), func(w io.Writer) error { _, err := w.Write(data); return err })
		if err != nil {
			t.Fatal(err)
		}
		defer archive.Close()
		if checkZIPDirectory(archive, archive.Size()) == nil {
			reader, err := zip.NewReader(archive, archive.Size())
			if err == nil && len(reader.File) > 8192 {
				t.Fatal("ZIP preflight admitted excessive central records")
			}
		}
	})
}
