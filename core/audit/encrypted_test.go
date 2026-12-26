package audit

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func encryptedFixture(t *testing.T) (*Log, string, []byte, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.pending")
	key, id := bytes.Repeat([]byte{0x42}, 32), strings.Repeat("a", 32)
	log, err := NewEncrypted(path, key, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	return log, path, key, id
}

func TestEncryptedJournalNoPlaintextAndCompleteFinalization(t *testing.T) {
	log, path, key, id := encryptedFixture(t)
	if _, err := NewEncrypted(path, key, id); err == nil {
		t.Fatal("existing journal replaced")
	}
	for _, subject := range []string{"private-operation-subject-one", "private-operation-subject-two"} {
		if err := log.Append("synthetic-private-operation", subject, "COMPLETED"); err != nil {
			t.Fatal(err)
		}
		wire, err := os.ReadFile(path)
		if err != nil || bytes.Contains(wire, []byte(subject)) || bytes.Contains(wire, []byte("synthetic-private-operation")) || bytes.Contains(wire, []byte(`"sequence"`)) {
			t.Fatal("working event leaked as plaintext", err)
		}
	}
	if _, err := log.ReadVerified(); err == nil {
		t.Fatal("open journal finalized")
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal("close is not idempotent", err)
	}
	if err := log.Append("late", "case", "STARTED"); !errors.Is(err, os.ErrClosed) {
		t.Fatal("closed writer accepted event", err)
	}
	plain, err := log.ReadVerified()
	if err != nil {
		t.Fatal(err)
	}
	events, err := Parse(plain)
	if err != nil || len(events) != 2 || events[1].Subject != "private-operation-subject-two" {
		t.Fatal("event chain lost", err)
	}
	inspection, err := InspectEncrypted(path, key, id)
	if err != nil || inspection.Complete || inspection.Status != "UNFINALIZED" || len(inspection.Events) != 2 || inspection.TailStatus != "FRAME_BOUNDARY_UNANCHORED" {
		t.Fatal("unsigned journal promoted to complete", inspection, err)
	}
	for _, invalid := range []struct {
		key []byte
		id  string
	}{{bytes.Repeat([]byte{0x43}, 32), id}, {key, strings.Repeat("b", 32)}} {
		if _, err := InspectEncrypted(path, invalid.key, invalid.id); err == nil {
			t.Fatal("wrong owner/case authenticated")
		}
	}
}

func TestEncryptedJournalRejectsChangedOrderAndTruncatedFinalLength(t *testing.T) {
	log, path, key, id := encryptedFixture(t)
	for i := 0; i < 3; i++ {
		if err := log.Append("fixture", "original", "COMPLETED"); err != nil {
			t.Fatal(err)
		}
	}
	log.Close()
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	firstEnd := journalHeaderSize + 4 + int(binary.BigEndian.Uint32(original[journalHeaderSize:]))
	secondEnd := firstEnd + 4 + int(binary.BigEndian.Uint32(original[firstEnd:]))
	variants := map[string][]byte{
		"valid suffix removed": append([]byte{}, original[:secondEnd]...),
		"torn tail":            append([]byte{}, original[:len(original)-7]...),
		"middle frame removed": append(append([]byte{}, original[:firstEnd]...), original[secondEnd:]...),
		"reordered":            append(append(append([]byte{}, original[:journalHeaderSize]...), original[firstEnd:secondEnd]...), original[journalHeaderSize:firstEnd]...),
		"partial length":       append(append([]byte{}, original[:firstEnd]...), 0, 1),
		"oversized length":     append(append([]byte{}, original[:firstEnd]...), 0xff, 0xff, 0xff, 0xff),
	}
	changed := append([]byte{}, original...)
	changed[firstEnd+6] ^= 1
	variants["changed second frame"] = changed
	changed = append([]byte{}, original...)
	changed[len(journalMagic)+1] ^= 1
	variants["changed header"] = changed
	for name, data := range variants {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := log.ReadVerified(); err == nil {
				t.Fatal("changed final chain accepted")
			}
			inspection, err := InspectEncrypted(path, key, id)
			if name == "changed header" || name == "reordered" {
				if err == nil {
					t.Fatal("first authenticated frame did not bind header/order")
				}
				return
			}
			if err != nil || inspection.Complete || len(inspection.Events) < 1 || len(inspection.Events) >= 3 {
				t.Fatal("available prefix not explicitly incomplete", inspection, err)
			}
			if name != "valid suffix removed" && inspection.TailStatus != "TRUNCATED_OR_INVALID_TAIL" {
				t.Fatal("bad tail hidden", inspection)
			}
		})
	}
}

type faultJournal struct {
	file interface {
		io.Writer
		Sync() error
		Close() error
	}
	writes             int
	short, syncFailure bool
}

func (f *faultJournal) Write(data []byte) (int, error) {
	f.writes++
	if f.short {
		return f.file.Write(data[:len(data)/2])
	}
	return f.file.Write(data)
}
func (f *faultJournal) Sync() error {
	if f.syncFailure {
		return errors.New("synthetic sync failure")
	}
	return f.file.Sync()
}
func (f *faultJournal) Close() error { return f.file.Close() }

func TestEncryptedJournalWriteFailureLatchesWithoutLosingPriorEvents(t *testing.T) {
	for _, short := range []bool{true, false} {
		t.Run(map[bool]string{true: "short write", false: "sync failure"}[short], func(t *testing.T) {
			log, path, key, id := encryptedFixture(t)
			if err := log.Append("prior", "original", "COMPLETED"); err != nil {
				t.Fatal(err)
			}
			fault := &faultJournal{file: log.file, short: short, syncFailure: !short}
			log.file = fault
			if err := log.Append("failed", "retained", "STARTED"); err == nil {
				t.Fatal("failed append accepted")
			}
			if err := log.Append("later", "never written", "STARTED"); err == nil || fault.writes != 1 {
				t.Fatal("failed writer continued", err, fault.writes)
			}
			log.Close()
			if _, err := log.ReadVerified(); err == nil {
				t.Fatal("failed writer finalized")
			}
			inspection, err := InspectEncrypted(path, key, id)
			if err != nil || inspection.Complete || len(inspection.Events) < 1 || inspection.Events[0].Kind != "prior" {
				t.Fatal("prior available events lost", inspection, err)
			}
		})
	}
}

func TestEncryptedJournalConcurrentRecordsAndBudget(t *testing.T) {
	log, path, _, _ := encryptedFixture(t)
	var group sync.WaitGroup
	for i := 0; i < 20; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if err := log.Append("concurrent", "case", "COMPLETED"); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	log.bytes = 4 << 20
	if err := log.Append("over budget", "case", "STARTED"); err == nil {
		t.Fatal("budget bypassed")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("budget rejection changed prior records", err)
	}
	log.Close()
	if _, err := log.ReadVerified(); err != nil {
		t.Fatal(err)
	}
}

func TestEncryptedJournalKilledWriter(t *testing.T) {
	if os.Getenv("GUARD_JOURNAL_KILL_FIXTURE") == "1" {
		path := os.Getenv("GUARD_JOURNAL_FIXTURE_PATH")
		log, err := NewEncrypted(path, bytes.Repeat([]byte{0x52}, 32), strings.Repeat("c", 32))
		if err != nil {
			t.Fatal(err)
		}
		if err = log.Append("synced-before-kill", "synthetic only", "COMPLETED"); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path+".ready", []byte("synced"), 0600); err != nil {
			t.Fatal(err)
		}
		for {
			time.Sleep(time.Second)
		}
	}
	path := filepath.Join(t.TempDir(), "interrupted.pending")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(self, "-test.run=^TestEncryptedJournalKilledWriter$")
	child.Env = append(os.Environ(), "GUARD_JOURNAL_KILL_FIXTURE=1", "GUARD_JOURNAL_FIXTURE_PATH="+path)
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { child.Process.Kill(); child.Wait() }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err = os.Stat(path + ".ready"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fixture did not sync its journal")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err = child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	child.Wait()
	inspection, err := InspectEncrypted(path, bytes.Repeat([]byte{0x52}, 32), strings.Repeat("c", 32))
	if err != nil || inspection.Complete || len(inspection.Events) != 1 || inspection.Events[0].Kind != "synced-before-kill" {
		t.Fatal("synced event lost after killed writer", inspection, err)
	}
}

func FuzzEncryptedJournal(f *testing.F) {
	key, id := bytes.Repeat([]byte{0x53}, 32), strings.Repeat("d", 32)
	aead, err := journalCipher(key, id)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte{})
	f.Add([]byte(journalMagic + strings.Repeat("x", 32)))
	event := Event{Sequence: 1, At: time.Unix(1, 0).UTC(), Kind: "synthetic", Subject: "inert", Status: "STARTED"}
	event.Hash = eventHash(event)
	plain, _ := json.Marshal(event)
	log := &Log{aead: aead, caseID: id, header: []byte(journalMagic + strings.Repeat("x", 32))}
	f.Add(append(append([]byte{}, log.header...), log.encryptFrame(append(plain, '\n'))...))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > journalLimit {
			return
		}
		plain, _, err := decodeJournal(data, aead, id, true)
		if err == nil {
			if _, err := Parse(plain); err != nil {
				t.Fatal("decoder accepted invalid chain", err)
			}
		}
	})
}
