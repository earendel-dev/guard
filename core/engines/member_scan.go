package engines

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"time"

	"github.com/earendel-dev/guard/core/process"
)

// MemberScan is supplemental. A scan of the expanded bytes cannot clear a
// timeout on the original container. Names are generated from central directory
// indexes and never taken from an untrusted archive.
type MemberScan struct {
	Nonempty   int            `json:"nonempty"`
	Completed  int            `json:"completed"`
	Empty      int            `json:"empty"`
	Batches    int            `json:"batches"`
	Reason     string         `json:"reason,omitempty"`
	Exceptions []ArtifactScan `json:"exceptions,omitempty"`
}

// The caller retains the same immutable APK used for the original scan and
// independent directory, overlap, decompression and CRC checks.
func ScanTimedOutAPKMembers(ctx context.Context, profile process.SandboxConfig, out *CapturedResult, source io.ReaderAt, size int64) {
	if out == nil || !process.LongClamAV(ctx) || out.Kind != "clamav" || out.Configuration.Kind != "clamav" || out.Status != "PARTIAL" || len(out.Artifacts) != 1 || ctx.Err() != nil {
		return
	}
	row := &out.Artifacts[0]
	cover := row.ArchiveCoverage
	if row.Status != "PARTIAL" || !row.BytecodeTimeout || cover == nil || cover.MemberScan != nil || cover.Members == nil {
		return
	}
	m := cover.Members
	if m.Reason != "" || m.Entries <= 0 || m.Entries > 10000 || m.Entries != m.Verified || source == nil || size <= 0 || size > 512<<20 {
		return
	}
	reader, err := zip.NewReader(source, size)
	if err != nil || len(reader.File) != m.Entries {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	cover.MemberScan = scanMemberBatches(ctx, reader.File, out, func(batch map[string][]byte, large bool) CapturedResult {
		return scanCaptured(ctx, profile, out.Configuration, batch, time.Now().UTC(), large)
	})
}

func scanMemberBatches(ctx context.Context, files []*zip.File, out *CapturedResult, scan func(map[string][]byte, bool) CapturedResult) *MemberScan {
	s := &MemberScan{}
	for _, f := range files {
		if f.UncompressedSize64 == 0 {
			s.Empty++
		} else {
			s.Nonempty++
		}
	}
	batch := map[string][]byte{}
	bytes := 0
	wipe := func() {
		for _, b := range batch {
			clear(b)
		}
		clear(batch)
		bytes = 0
	}
	defer wipe()
	flush := func() bool {
		if len(batch) == 0 {
			return true
		}
		if ctx.Err() != nil {
			s.Reason = "INTERRUPTED"
			return false
		}
		if s.Batches >= 100 {
			s.Reason = "BATCH_LIMIT"
			return false
		}
		result := scan(batch, len(batch) == 1 && bytes > 32<<20)
		s.Batches++
		for _, hit := range result.Findings {
			hit.ID = fmt.Sprintf("clamav-member-%d", len(out.Findings)+1)
			hit.Detail = fmt.Sprintf("Expanded APK member %s. %s", hit.Artifact, hit.Detail)
			hit.Artifact = out.Artifacts[0].Artifact
			out.Findings = append(out.Findings, hit)
		}
		if len(result.Artifacts) != len(batch) || result.Status != "COMPLETED" && result.Status != "PARTIAL" {
			s.Reason = "BATCH_FAILED"
			return false
		}
		for _, row := range result.Artifacts {
			b, ok := batch[row.Artifact]
			if !ok {
				s.Reason = "BATCH_FAILED"
				return false
			}
			clear(b)
			delete(batch, row.Artifact)
			if row.Status == "COMPLETED" {
				s.Completed++
			}
			if row.Status != "COMPLETED" || len(row.Matches) > 0 {
				s.Exceptions = append(s.Exceptions, row)
			}
		}
		wipe()
		if len(s.Exceptions) > 128 || len(out.Findings) > 512 {
			s.Reason = "RESULT_LIMIT"
			return false
		}
		return true
	}
	for i, f := range files {
		if ctx.Err() != nil {
			s.Reason = "INTERRUPTED"
			return s
		}
		if f.UncompressedSize64 == 0 {
			continue
		}
		if f.UncompressedSize64 > process.NativeLargeAPKBytes {
			s.Reason = "MEMBER_SIZE_LIMIT"
			return s
		}
		n := int(f.UncompressedSize64)
		if (len(batch) == 128 || bytes+n > process.NativeBatchBytes || n > 32<<20) && !flush() {
			return s
		}
		stream, err := f.Open()
		if err != nil {
			s.Reason = "MEMBER_READ"
			return s
		}
		b := make([]byte, n)
		_, err = io.ReadFull(stream, b)
		var extra [1]byte
		more, end := stream.Read(extra[:])
		closeErr := stream.Close()
		if err != nil || more != 0 || end != io.EOF || closeErr != nil {
			clear(b)
			s.Reason = "MEMBER_READ"
			return s
		}
		batch[fmt.Sprintf("member-%05d.bin", i)] = b
		bytes += n
		if n > 32<<20 && !flush() {
			return s
		}
	}
	if flush() && s.Completed != s.Nonempty {
		s.Reason = "INCOMPLETE"
	}
	return s
}
