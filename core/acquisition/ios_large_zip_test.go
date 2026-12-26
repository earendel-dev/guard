package acquisition

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"testing"
)

func TestLargeIOSZIPSelectsExactDatabasesAndMatchingSidecars(t *testing.T) {
	t.Setenv("GODEBUG", "zipinsecurepath=0")
	const history = "private/var/mobile/Library/Safari/History.db"
	const usage = "private/var/wireless/Library/Databases/DataUsage.sqlite"
	for _, tc := range []struct {
		name    string
		entries []string
		want    int
	}{
		{"supported", []string{"/" + history, "/" + history + "-wal", "/" + usage + "-wal", "../../ignored"}, 2},
		{"wrapped", []string{"/export/" + history, "/export/" + usage}, 2},
		{"mixed-roots", []string{"/" + history, "/export/" + usage}, 0},
		{"duplicate-normalized", []string{"/" + history, history}, 0},
		{"case-ambiguous-sidecar", []string{history, history + "-WAL"}, 0},
		{"orphan-only", []string{history + "-wal", "unrelated"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data bytes.Buffer
			w := zip.NewWriter(&data)
			for _, name := range tc.entries {
				member, err := w.Create(name)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := member.Write([]byte(name)); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			size := int64(data.Len())
			members, count, _, err := iosZIPMembers(t.Context(), bytes.NewReader(data.Bytes()), size, 1)
			if count != len(tc.entries) || len(members) != tc.want || (err == nil) != (tc.want > 0) {
				t.Fatalf("members=%+v count=%d err=%v", members, count, err)
			}
			for _, member := range members {
				got, err := readIOSZIPMember(member.file)
				if err != nil || string(got) != member.file.Name {
					t.Fatalf("selected bytes lost identity: %q, %v", got, err)
				}
			}
			broken := bytes.Clone(data.Bytes())
			end := broken[len(broken)-22:]
			binary.LittleEndian.PutUint16(end[8:], 1)
			binary.LittleEndian.PutUint16(end[10:], 1)
			if _, _, err := boundedIOSZIPDirectory(bytes.NewReader(broken), size); err == nil {
				t.Fatal("contradictory directory entry count accepted")
			}
		})
	}
}

func TestLargeIOSZIPScopeVersionKeepsHistoricalInputs(t *testing.T) {
	const history = "private/var/mobile/Library/Safari/History.db"
	const sms = "private/var/mobile/Library/SMS/sms.db"
	const shutdown = "private/var/db/diagnostics/shutdown.log"
	const chromeRoot = "private/var/mobile/Containers/Data/Application/A1/Library/Application Support/Google/Chrome/Default/"
	const firefox = "private/var/mobile/profile.profile/browser.db"
	var data bytes.Buffer
	writer := zip.NewWriter(&data)
	names := []string{history, sms, sms + "-wal", shutdown, shutdown + "-wal", "private/var/mobile/Library/SMS/Attachments/excluded.bin",
		chromeRoot + "History", chromeRoot + "History-wal", chromeRoot + "Favicons-shm", firefox, firefox + "-journal"}
	for _, name := range names {
		member, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := member.Write([]byte(name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		version int
		want    []string
	}{
		{1, []string{history}},
		{2, []string{shutdown, sms, sms + "-wal", history}},
		{3, []string{shutdown, chromeRoot + "History", chromeRoot + "History-wal", sms, sms + "-wal", history, firefox, firefox + "-journal"}},
	} {
		members, count, _, err := iosZIPMembers(t.Context(), bytes.NewReader(data.Bytes()), int64(data.Len()), tc.version)
		if err != nil || count != len(names) || len(members) != len(tc.want) {
			t.Fatalf("schema %d members=%+v count=%d err=%v", tc.version, members, count, err)
		}
		for i, member := range members {
			if member.path != tc.want[i] {
				t.Fatalf("schema %d gave %q, want %q", tc.version, member.path, tc.want[i])
			}
		}
	}
}

func TestLargeIOSZIPSkipsWholeOversizedDatabaseGroup(t *testing.T) {
	const history = "private/var/mobile/Library/Safari/History.db"
	const sms = "private/var/mobile/Library/SMS/sms.db"
	var data bytes.Buffer
	writer := zip.NewWriter(&data)
	for _, name := range []string{history, sms, sms + "-wal"} {
		member, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if name == sms+"-wal" {
			chunk := make([]byte, 1<<20)
			for range 33 {
				if _, err := member.Write(chunk); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	members, count, skipped, err := iosZIPMembers(t.Context(), bytes.NewReader(data.Bytes()), int64(data.Len()), currentIOSZIPScope)
	if err != nil || count != 3 || len(members) != 1 || members[0].path != history || len(skipped) != 1 || skipped[0] != (IOSZIPSkipped{sms, "MEMBER_EXCEEDS_LIMIT"}) {
		t.Fatalf("oversized sidecar did not exclude its whole database group: %+v, %+v, %v", members, skipped, err)
	}
}
