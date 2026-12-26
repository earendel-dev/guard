package guard

import (
	"context"
	"errors"
	"time"
)

// EventCoverage describes selected-file notification coverage, not OS attestation.
type EventCoverage struct {
	Backend string    `json:"backend"`
	Status  string    `json:"status"`
	Started time.Time `json:"started,omitempty"`
	Stopped time.Time `json:"stopped,omitempty"`
	Files   int       `json:"files"`
	Watches int       `json:"watches"`
	Batches uint64    `json:"batches"`
}

type fileEvent struct{ Kind, Path, Detail string }
type eventBackend interface {
	Add(string) error
	Drain() (*fileEvent, uint64, error)
	Wait() error
	Counts() (int, int)
	Close() error
}

// Failed closes on the first latched violation from either content or events.
func (m *Monitor) Failed() <-chan struct{} { return m.failed }

// StartEvents installs watches, then rechecks all existing identities before
// permitting acquisition. Unsupported platforms retain explicit periodic scope.
// The caller must StopEvents; cancelling ctx alone is not a normal stop boundary.
func (m *Monitor) StartEvents(ctx context.Context) error {
	m.eventLifecycle.Lock()
	defer m.eventLifecycle.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.compromised {
		return ErrUntrusted
	}
	if m.eventCoverage.Status != "NOT_STARTED" {
		return errors.New("file event monitor already started or stopped")
	}
	backend, err := newEventBackend()
	if err != nil {
		m.eventCoverage = EventCoverage{Backend: "LINUX_INOTIFY", Status: "FAILED"}
		return m.latch("EVENT_WATCH_SETUP_FAILED", "", "File notification initialization failed; no silent periodic fallback")
	}
	if backend == nil {
		m.eventCoverage = EventCoverage{Backend: "NONE", Status: "UNSUPPORTED"}
		return nil
	}
	m.events = backend
	m.eventCoverage = EventCoverage{Backend: "LINUX_INOTIFY", Status: "ACTIVE", Started: time.Now().UTC()}
	for _, path := range m.paths {
		if err = ctx.Err(); err != nil {
			break
		}
		if err = backend.Add(path); err != nil {
			err = m.latch("EVENT_WATCH_SETUP_FAILED", path, "Selected component or ancestor could not be watched within bounded limits")
			break
		}
	}
	if err == nil {
		err = m.checkLocked(ctx)
	}
	if err != nil {
		m.eventCoverage.Files, m.eventCoverage.Watches = backend.Counts()
		backend.Close()
		m.events = nil
		m.eventCoverage.Status, m.eventCoverage.Stopped = "FAILED", time.Now().UTC()
		return err
	}
	m.eventStop, m.eventDone = make(chan struct{}), make(chan struct{})
	go m.eventLoop(backend, m.eventStop, m.eventDone)
	return nil
}

func (m *Monitor) eventLoop(backend eventBackend, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	for {
		select {
		case <-stop:
			return
		default:
		}
		err := backend.Wait()
		m.mu.Lock()
		if err != nil {
			m.latch("EVENT_WATCH_IO_FAILED", "", "Kernel file event wait failed")
		} else {
			err = m.drainEventsLocked()
		}
		failed := m.compromised
		m.mu.Unlock()
		if err != nil || failed {
			return
		}
	}
}

func (m *Monitor) drainEventsLocked() error {
	if m.compromised {
		return ErrUntrusted
	}
	if m.events == nil {
		return nil
	}
	event, count, err := m.events.Drain()
	m.eventCoverage.Batches += count
	if err != nil {
		m.eventCoverage.Status = "FAILED"
		return m.latch("EVENT_WATCH_IO_FAILED", "", "Kernel file event stream failed or was malformed")
	}
	if event != nil {
		m.eventCoverage.Status = "FAILED"
		return m.latch(event.Kind, event.Path, event.Detail)
	}
	return nil
}

// StopEvents joins the reader and drains queued events before closing the fd.
// Normal stop/cancellation does not fabricate watch-loss violations.
func (m *Monitor) StopEvents() error {
	m.eventLifecycle.Lock()
	defer m.eventLifecycle.Unlock()
	m.mu.Lock()
	stop, done := m.eventStop, m.eventDone
	if stop != nil {
		close(stop)
		m.eventStop = nil
	}
	m.mu.Unlock()
	if done != nil {
		<-done
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.events != nil {
		err := m.drainEventsLocked()
		m.eventCoverage.Files, m.eventCoverage.Watches = m.events.Counts()
		closeErr := m.events.Close()
		m.events, m.eventDone = nil, nil
		m.eventCoverage.Stopped = time.Now().UTC()
		if err == nil && closeErr != nil {
			err = m.latch("EVENT_WATCH_IO_FAILED", "", "File event descriptor close failed")
		}
		if err != nil {
			m.eventCoverage.Status = "FAILED"
		} else {
			m.eventCoverage.Status = "STOPPED"
		}
		return err
	}
	if m.compromised {
		return ErrUntrusted
	}
	return nil
}
