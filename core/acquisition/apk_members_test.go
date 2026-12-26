package acquisition

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"testing"
)

func makeMemberArchive(t *testing.T, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for i, name := range names {
		method := uint16(zip.Store)
		if i%2 != 0 {
			method = zip.Deflate
		}
		file, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = file.Write([]byte("synthetic inert data")); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestVerifyAPKMembersRejectsAmbiguityAndCorruption(t *testing.T) {
	for _, tc := range []struct{ name, reason string }{
		{"intact", ""}, {"interrupted", "INTERRUPTED"}, {"oversize", "INPUT_LIMIT"},
		{"bad-data", "MEMBER_INTEGRITY"}, {"duplicate", "UNSUPPORTED_MEMBER"},
		{"traversal", "UNSUPPORTED_MEMBER"}, {"wrong-local-name", "INCONSISTENT_HEADERS"},
		{"wrong-method", "INCONSISTENT_HEADERS"}, {"wrong-flags", "INCONSISTENT_HEADERS"},
		{"wrong-descriptor", "INCONSISTENT_HEADERS"}, {"overlap", "OVERLAPPING_MEMBERS"},
		{"large-member", "EXPANSION_LIMIT"}, {"bad-directory", "INVALID_DIRECTORY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			data := makeMemberArchive(t, "first", "second")
			little := binary.LittleEndian
			dir := bytes.Index(data, []byte{'P', 'K', 1, 2})
			descriptor := bytes.Index(data, []byte{'P', 'K', 7, 8})
			switch tc.name {
			case "interrupted":
				cancel()
			case "bad-data":
				data[35] ^= 1
			case "duplicate":
				data = makeMemberArchive(t, "same", "same")
			case "traversal":
				data = makeMemberArchive(t, "../unsafe")
			case "wrong-local-name":
				data[30] ^= 1
			case "wrong-method":
				data[8] ^= 8
			case "wrong-flags":
				data[6] ^= 8
			case "wrong-descriptor":
				data[descriptor+4] ^= 1
			case "large-member":
				little.PutUint32(data[dir+24:], 256<<20+1)
			case "bad-directory":
				data[dir] = 0
			case "overlap":
				// Put the second local record inside a synthetic stored member.
				data = makeMemberArchive(t, "first", "second")
				end := bytes.LastIndex(data, []byte{'P', 'K', 7, 8})
				little.PutUint16(data[6:], 0)
				little.PutUint16(data[dir+8:], 0)
				little.PutUint32(data[14:], little.Uint32(data[dir+16:]))
				for _, offset := range []int{18, 22, dir + 20, dir + 24} {
					little.PutUint32(data[offset:], uint32(end-35))
				}
			}
			size := int64(len(data))
			if tc.name == "oversize" {
				size = 513 << 20
			}
			got := VerifyAPKMembers(ctx, bytes.NewReader(data), size)
			if tc.name == "traversal" && got.Reason == "INVALID_DIRECTORY" {
				return
			} // zipinsecurepath=0
			if got.Reason != tc.reason || tc.reason == "" && (got.Verified != 2 || got.Entries != 2) {
				t.Fatalf("%+v", got)
			}
		})
	}
}
