package engines

import (
	"archive/zip"
	"bytes"
	"testing"
)

func TestMemberChecksKeepClamAVTimeoutAndAllMatches(t *testing.T) {
	var data bytes.Buffer
	archive := zip.NewWriter(&data)
	w, err := archive.Create("classes.dex")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write([]byte("inert fixture")); err != nil {
		t.Fatal(err)
	}
	if err = archive.Close(); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		name                     string
		known, timeout, expected bool
	}{
		{"sample.apk", false, true, true}, {"blob.dat", true, true, true}, {"input.zip", false, true, false}, {"sample.apk", true, false, false},
	} {
		row := ArtifactScan{Artifact: item.name, Status: "PARTIAL", BytecodeTimeout: item.timeout, Matches: []string{"Synthetic.Test"}, ArchiveCoverage: zipCoverage(data.Bytes())}
		supplementClamAVTimeout(t.Context(), &row, bytes.NewReader(data.Bytes()), int64(data.Len()), item.known)
		m := row.ArchiveCoverage.Members
		if (m != nil) != item.expected || m != nil && (m.Verified != 1 || m.Reason != "") || row.Status != "PARTIAL" || row.BytecodeTimeout != item.timeout || len(row.Matches) != 1 || row.Matches[0] != "Synthetic.Test" {
			t.Fatal(item, row)
		}
	}
}
