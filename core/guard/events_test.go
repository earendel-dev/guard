package guard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/earendel-dev/guard/core/integrity"
)

type failedEventBackend struct {
	event                  *fileEvent
	drainError, errorClose error
	closed                 bool
}

func (b *failedEventBackend) Add(string) error                   { return nil }
func (b *failedEventBackend) Drain() (*fileEvent, uint64, error) { return b.event, 1, b.drainError }
func (b *failedEventBackend) Wait() error                        { return nil }
func (b *failedEventBackend) Counts() (int, int)                 { return 1, 2 }
func (b *failedEventBackend) Close() error                       { b.closed = true; return b.errorClose }

func eventTestMonitor(t *testing.T) *Monitor {
	t.Helper()
	path := filepath.Join(t.TempDir(), "component")
	if err := os.WriteFile(path, []byte("reviewed"), 0600); err != nil {
		t.Fatal(err)
	}
	hash, _ := integrity.Digest(path)
	m, err := New(map[string]string{path: hash})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestNotificationFailureLatchesWithoutAttributingUnobservedFile(t *testing.T) {
	for _, kind := range []string{"overflow", "malformed", "close"} {
		t.Run(kind, func(t *testing.T) {
			m := eventTestMonitor(t)
			backend := &failedEventBackend{}
			switch kind {
			case "overflow":
				backend.event = &fileEvent{Kind: "EVENT_QUEUE_OVERFLOW", Detail: "Synthetic lost notification coverage"}
			case "malformed":
				backend.drainError = errors.New("synthetic malformed event")
			case "close":
				backend.errorClose = errors.New("synthetic close failure")
			}
			m.events = backend
			m.eventCoverage = EventCoverage{Backend: "LINUX_INOTIFY", Status: "ACTIVE"}
			if !errors.Is(m.StopEvents(), ErrUntrusted) || !backend.closed {
				t.Fatal("notification loss/close silently succeeded")
			}
			snapshot := m.Snapshot()
			if snapshot.FirstViolation == nil || snapshot.FirstViolation.Path != "" || snapshot.Events.Status != "FAILED" || snapshot.Events.Stopped.IsZero() {
				t.Fatal("lost coverage became fabricated component attribution", snapshot)
			}
			select {
			case <-m.Failed():
			default:
				t.Fatal("event failure did not signal cancellation")
			}
			first := *snapshot.FirstViolation
			if !errors.Is(m.StopEvents(), ErrUntrusted) || *m.Snapshot().FirstViolation != first {
				t.Fatal("repeat close changed first violation")
			}
		})
	}
}

func TestUnsupportedEventPlatformRemainsExplicitAndDoesNotBreakPeriodicGuard(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("non-Linux notification contract")
	}
	m := eventTestMonitor(t)
	if err := m.StartEvents(context.Background()); err != nil {
		t.Fatal(err)
	}
	if snapshot := m.Snapshot(); snapshot.Events.Status != "UNSUPPORTED" || snapshot.Events.Backend != "NONE" || snapshot.Events.Files != 0 {
		t.Fatal("unsupported platform claimed active notifications", snapshot)
	}
	if err := m.Check(); err != nil {
		t.Fatal(err)
	}
	if err := m.StopEvents(); err != nil {
		t.Fatal(err)
	}
}
