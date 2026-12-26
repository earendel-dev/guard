package engines

import (
	"archive/zip"
	"bytes"
	"testing"
)

func TestDeclaredArchiveCoverage(t *testing.T) {
	makeZIP := func(headers []zip.FileHeader) []byte {
		var output bytes.Buffer
		writer := zip.NewWriter(&output)
		for i := range headers {
			headers[i].CompressedSize64 = 1
			headers[i].UncompressedSize64 = 1
			member, err := writer.CreateRaw(&headers[i])
			if err != nil {
				t.Fatal(err)
			}
			if _, err := member.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return output.Bytes()
	}
	for _, sample := range []struct {
		headers []zip.FileHeader
		status  string
	}{
		{[]zip.FileHeader{{Name: "benign", Method: zip.Store}}, "COMPLETED"},
		{[]zip.FileHeader{{Name: "encrypted", Method: zip.Store, Flags: 1}}, "PARTIAL"},
		{[]zip.FileHeader{{Name: "unsupported", Method: 99}}, "PARTIAL"},
		{[]zip.FileHeader{{Name: "duplicate", Method: zip.Store}, {Name: "duplicate", Method: zip.Store}}, "PARTIAL"},
	} {
		coverage := zipCoverage(makeZIP(sample.headers))
		if coverage == nil || coverage.Status != sample.status {
			t.Fatal("wrong independent ZIP coverage", coverage)
		}
	}
	if zipCoverage([]byte("benign raw bytes")) != nil {
		t.Fatal("nonarchive input invented ZIP coverage")
	}
	if result := zipCoverage([]byte{'P', 'K', 3, 4}); result == nil || result.Status != "PARTIAL" {
		t.Fatal("invalid ZIP was considered complete")
	}
}
