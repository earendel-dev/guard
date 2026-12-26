package engines

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/earendel-dev/guard/core/model"
)

func TestSeparateMemberScanAccounting(t *testing.T) {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for i := 0; i < 130; i++ {
		f, err := w.Create(fmt.Sprintf("original-name-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			if _, err = f.Write([]byte("inert")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if err != nil {
		t.Fatal(err)
	}
	original := CapturedResult{Kind: "clamav", Status: "PARTIAL", Artifacts: []ArtifactScan{{Artifact: "original.apk", Status: "PARTIAL", BytecodeTimeout: true, Matches: []string{"Original"}}}}
	s := scanMemberBatches(t.Context(), archive.File, &original, func(batch map[string][]byte, large bool) CapturedResult {
		if large || len(batch) > 128 {
			t.Fatal("unbounded batch")
		}
		r := CapturedResult{Status: "COMPLETED"}
		for name, data := range batch {
			if string(data) != "inert" || !artifactMemberName(name) {
				t.Fatal("invalid input", name)
			}
			row := ArtifactScan{Artifact: name, Status: "COMPLETED"}
			if name == "member-00001.bin" {
				r.Findings = []model.Finding{{ID: "a", Artifact: name, Detail: "inert match"}}
				row.Matches = []string{"fixture"}
			}
			if name == "member-00002.bin" {
				row.Status = "PARTIAL"
				r.Status = "PARTIAL"
			}
			r.Artifacts = append(r.Artifacts, row)
		}
		return r
	})
	if s.Completed != 128 || s.Nonempty != 129 || s.Empty != 1 || s.Batches != 2 || s.Reason != "INCOMPLETE" || len(s.Exceptions) != 2 {
		t.Fatal(s)
	}
	if len(original.Findings) != 1 || original.Findings[0].Artifact != "original.apk" || original.Status != "PARTIAL" || !original.Artifacts[0].BytecodeTimeout || original.Artifacts[0].Matches[0] != "Original" {
		t.Fatal(original)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if s := scanMemberBatches(ctx, archive.File, &original, nil); s.Reason != "INTERRUPTED" || s.Completed > 0 {
		t.Fatal(s)
	}
	if s := scanMemberBatches(t.Context(), archive.File, &original, func(map[string][]byte, bool) CapturedResult { return CapturedResult{Status: "COMPLETED"} }); s.Reason != "BATCH_FAILED" || s.Completed > 0 {
		t.Fatal(s)
	}
}
func artifactMemberName(s string) bool {
	var n int
	_, err := fmt.Sscanf(s, "member-%d.bin", &n)
	return err == nil && n > 0 && n < 130 && fmt.Sprintf("member-%05d.bin", n) == s
}
