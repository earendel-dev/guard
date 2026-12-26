//go:build linux

package guard

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
	"golang.org/x/sys/unix"
)

func watchedFixture(t *testing.T) (*Monitor, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "components")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "module")
	if err := os.WriteFile(path, []byte("reviewed bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	hash, err := integrity.Digest(path)
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(map[string]string{path: hash})
	if err != nil {
		t.Fatal(err)
	}
	if err = m.StartEvents(context.Background()); err != nil {
		t.Fatal(err, m.Snapshot())
	}
	t.Cleanup(func() { m.StopEvents() })
	return m, path
}

func waitEventViolation(t *testing.T, m *Monitor, path string) Snapshot {
	t.Helper()
	select {
	case <-m.Failed():
	case <-time.After(3 * time.Second):
		t.Fatal("kernel event did not latch without any content polling")
	}
	snapshot := m.Snapshot()
	if snapshot.FirstViolation == nil || snapshot.FirstViolation.Path != path || snapshot.Events.Backend != "LINUX_INOTIFY" || snapshot.Events.Status != "FAILED" {
		t.Fatal("missing bounded event evidence", snapshot)
	}
	if snapshot.FirstViolation.Kind != "FILE_MUTATION_EVENT" && snapshot.FirstViolation.Kind != "FILE_WATCH_LOST" {
		t.Fatal(snapshot.FirstViolation)
	}
	return snapshot
}

func TestLinuxEventsDetectTransientRestoredBytesWithoutHashTick(t *testing.T) {
	m, path := watchedFixture(t)
	before := m.Snapshot()
	info, _ := os.Stat(path)
	if err := os.WriteFile(path, []byte("transient changed content"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("reviewed bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	snapshot := waitEventViolation(t, m, path)
	if snapshot.Attempts != before.Attempts || !snapshot.FirstViolation.AffectedAfter.Equal(before.LastComplete) {
		t.Fatal("event detection required a periodic hash or lost prior complete boundary", snapshot)
	}
	if digest, err := integrity.Digest(path); err != nil || digest != before.Observations[0].ExpectedSHA256 {
		t.Fatal("fixture bytes were not restored", err)
	}
	first := *snapshot.FirstViolation
	if !errors.Is(m.Check(), ErrUntrusted) || *m.Snapshot().FirstViolation != first {
		t.Fatal("restoration erased the first event")
	}
}

func TestLinuxEventsWatchHardlinksMetadataReplacementAndAncestors(t *testing.T) {
	for _, mode := range []string{"hardlink", "chmod", "replace", "delete", "ancestor"} {
		t.Run(mode, func(t *testing.T) {
			m, path := watchedFixture(t)
			switch mode {
			case "hardlink":
				alias := filepath.Join(t.TempDir(), "alias")
				if err := os.Link(path, alias); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(alias, []byte("changed through outside hardlink"), 0600); err != nil {
					t.Fatal(err)
				}
			case "chmod":
				if err := os.Chmod(path, 0400); err != nil {
					t.Fatal(err)
				}
			case "replace":
				tmp := filepath.Join(filepath.Dir(path), "replacement")
				if err := os.WriteFile(tmp, []byte("reviewed bytes"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(tmp, path); err != nil {
					t.Fatal(err)
				}
			case "delete":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "ancestor":
				if err := os.Rename(filepath.Dir(path), filepath.Dir(path)+".moved"); err != nil {
					t.Fatal(err)
				}
			}
			waitEventViolation(t, m, path)
		})
	}
}

func TestLinuxEventsIgnoreReadsAndSiblingWritesAndCloseWithoutLeaks(t *testing.T) {
	m, path := watchedFixture(t)
	for i := 0; i < 20; i++ {
		if _, err := os.ReadFile(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), "unrelated"), []byte("private unrelated contents"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Check(); err != nil {
		t.Fatal("unrelated activity became tampering", err, m.Snapshot())
	}
	var group sync.WaitGroup
	for i := 0; i < 8; i++ {
		group.Go(func() {
			if err := m.StopEvents(); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	snapshot := m.Snapshot()
	if snapshot.Events.Status != "STOPPED" || snapshot.Events.Files != 1 || snapshot.Events.Watches < 2 || snapshot.Events.Stopped.IsZero() || snapshot.FirstViolation != nil {
		t.Fatal(snapshot)
	}
	if err := m.StartEvents(context.Background()); err == nil {
		t.Fatal("a new watch silently reset a stopped coverage interval")
	}
	if err := os.WriteFile(path, []byte("after the explicitly closed interval"), 0600); err != nil {
		t.Fatal(err)
	}
	if m.Snapshot().FirstViolation != nil {
		t.Fatal("closed reader continued collecting events")
	}
}

func TestLinuxEventsLatePinsAndFinalDrain(t *testing.T) {
	m, first := watchedFixture(t)
	second := filepath.Join(t.TempDir(), "accepted-data")
	if err := os.WriteFile(second, []byte("accepted payload"), 0600); err != nil {
		t.Fatal(err)
	}
	hash, _ := integrity.Digest(second)
	before := m.Snapshot()
	if err := m.AddContext(context.Background(), map[string]string{second: hash}); err != nil {
		t.Fatal(err)
	}
	if m.Snapshot().Events.Files != 2 || m.Snapshot().Started != before.Started {
		t.Fatal("late accepted data reset coverage")
	}
	if err := os.WriteFile(second, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(m.StopEvents(), ErrUntrusted) {
		t.Fatal("close lost queued mutation")
	}
	if snapshot := m.Snapshot(); snapshot.FirstViolation == nil || snapshot.FirstViolation.Path != second || snapshot.FirstViolation.Path == first {
		t.Fatal(snapshot)
	}
}

func TestLinuxEventsSetupAndCancellationFailVisibly(t *testing.T) {
	m, path := watchedFixture(t)
	if err := m.StopEvents(); err != nil {
		t.Fatal(err)
	}
	hash, _ := integrity.Digest(path)
	other, err := New(map[string]string{path: hash})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(other.StartEvents(ctx), context.Canceled) || other.Snapshot().FirstViolation != nil {
		t.Fatal("cancelled setup fabricated tampering")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(other.StartEvents(context.Background()), ErrUntrusted) || other.Snapshot().Events.Status != "FAILED" || other.Snapshot().FirstViolation.Kind != "EVENT_WATCH_SETUP_FAILED" {
		t.Fatal("watch setup silently fell back", other.Snapshot())
	}
}

func encodedEvent(wd int, mask uint32, name string) []byte {
	length := 0
	if name != "" {
		length = (len(name) + 1 + 15) &^ 15
	}
	raw := make([]byte, unix.SizeofInotifyEvent+length)
	binary.NativeEndian.PutUint32(raw, uint32(int32(wd)))
	binary.NativeEndian.PutUint32(raw[4:], mask)
	binary.NativeEndian.PutUint32(raw[12:], uint32(length))
	copy(raw[16:], name)
	return raw
}

func TestLinuxEventParserLossOverflowAndMalformedFrames(t *testing.T) {
	b := &inotifyBackend{bindings: map[int][]watchBinding{4: {{path: "/reviewed", component: "/reviewed", directory: false}}}}
	for _, mask := range []uint32{unix.IN_Q_OVERFLOW, unix.IN_IGNORED, unix.IN_UNMOUNT} {
		wd := 4
		if mask == unix.IN_Q_OVERFLOW {
			wd = -1
		}
		event, err := b.decode(encodedEvent(wd, mask, ""))
		if err != nil || event == nil || (mask == unix.IN_Q_OVERFLOW && event.Path != "") {
			t.Fatal("lost coverage was ignored or fabricated a path", event, err)
		}
	}
	for _, raw := range [][]byte{{1}, encodedEvent(99, unix.IN_MODIFY, ""), encodedEvent(4, unix.IN_MODIFY, "bad/path")} {
		if _, err := b.decode(raw); err == nil {
			t.Fatal("malformed kernel event accepted")
		}
	}
	raw := encodedEvent(4, unix.IN_MODIFY, "x")
	binary.NativeEndian.PutUint32(raw[12:], 4096)
	if _, err := b.decode(raw); err == nil {
		t.Fatal("truncated filename accepted")
	}
	b.bindings[4] = []watchBinding{{path: "/parent", component: "/parent/selected", child: "selected", directory: true}}
	if event, err := b.decode(encodedEvent(4, unix.IN_MODIFY, "unrelated-private-name")); event != nil || err != nil {
		t.Fatal("unrelated filename was retained", event, err)
	}
}

func TestLinuxEventBoundsAndHardlinkAliases(t *testing.T) {
	m, path := watchedFixture(t)
	alias := filepath.Join(filepath.Dir(path), "other-link")
	if err := os.Link(path, alias); err != nil {
		t.Fatal(err)
	}
	// Creating a hardlink changes file metadata, so use a new baseline/watch.
	m.StopEvents()
	hash, _ := integrity.Digest(path)
	other, err := New(map[string]string{path: hash, alias: hash})
	if err != nil {
		t.Fatal(err)
	}
	if err = other.StartEvents(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer other.StopEvents()
	if other.Snapshot().Events.Files != 2 {
		t.Fatal("inode alias omitted")
	}
	if err = os.WriteFile(alias, []byte("mutation"), 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-other.Failed():
	case <-time.After(3 * time.Second):
		t.Fatal("hardlink alias lost file watch")
	}
	backend, err := newEventBackend()
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	if err = backend.Add(filepath.Join(filepath.Dir(path), strings.Repeat("x", 250), "missing")); err == nil {
		t.Fatal("unavailable path accepted")
	}
	bounded := backend.(*inotifyBackend)
	for i := 0; i < 128; i++ {
		bounded.paths[fmt.Sprintf("/bounded-%d", i)] = true
	}
	if err = bounded.Add(path); err == nil {
		t.Fatal("notification file-count limit bypassed")
	}
	bounded.paths = map[string]bool{}
	for i := 0; i < 1024; i++ {
		bounded.bindings[i] = nil
	}
	if err = bounded.Add(path); err == nil {
		t.Fatal("notification watch-count limit bypassed")
	}
}

func TestLinuxEventDescriptorClosesAndSymlinkAncestorsFailClosed(t *testing.T) {
	m, path := watchedFixture(t)
	backend := m.events.(*inotifyBackend)
	fd := backend.fd
	if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("notification descriptor can leak into workers", flags, err)
	}
	if err := m.StopEvents(); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatal("notification descriptor survived stop", err)
	}
	alias := filepath.Join(t.TempDir(), "linked-directory")
	if err := os.Symlink(filepath.Dir(path), alias); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(alias, filepath.Base(path))
	hash, _ := integrity.Digest(linked)
	other, err := New(map[string]string{linked: hash})
	if err != nil {
		t.Fatal(err)
	}
	if err = other.StartEvents(context.Background()); !errors.Is(err, ErrUntrusted) {
		other.StopEvents()
		t.Fatal("symlink ancestor silently supplied event coverage", err)
	}
}

func FuzzLinuxFileEventDecoder(f *testing.F) {
	f.Add(encodedEvent(4, unix.IN_MODIFY, "selected"))
	f.Add(encodedEvent(-1, unix.IN_Q_OVERFLOW, ""))
	f.Add([]byte{0, 1, 2})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 64<<10 {
			t.Skip()
		}
		b := &inotifyBackend{bindings: map[int][]watchBinding{4: {{path: "/parent", component: "/parent/selected", child: "selected", directory: true}}}}
		event, _ := b.decode(raw)
		if event != nil && event.Path != "" && event.Path != "/parent/selected" {
			t.Fatal("event invented an unrelated path")
		}
	})
}
