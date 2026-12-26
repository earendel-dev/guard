// Package guard detects changes to pinned files and wall-clock discontinuities.
// It supplements host observations; it cannot defeat an already compromised kernel.
package guard

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
)

var ErrUntrusted = errors.New("runtime integrity requires a new reviewed application session")

type Observation struct {
	Path           string    `json:"path"`
	ExpectedSHA256 string    `json:"expected_sha256"`
	ObservedSHA256 string    `json:"observed_sha256,omitempty"`
	Size           int64     `json:"size"`
	Mode           string    `json:"mode,omitempty"`
	Modified       time.Time `json:"modified,omitempty"`
	Checked        time.Time `json:"checked,omitempty"`
	Status         string    `json:"status"`
}

type Violation struct {
	Kind               string    `json:"kind"`
	Path               string    `json:"path,omitempty"`
	Detail             string    `json:"detail"`
	At                 time.Time `json:"at"`
	AffectedAfter      time.Time `json:"last_complete_verification,omitempty"`
	MonotonicElapsedNS int64     `json:"monotonic_elapsed_ns"`
	WallElapsedNS      int64     `json:"wall_elapsed_ns"`
}

// Snapshot is bounded structured evidence, not independent operating-system attestation.
type Snapshot struct {
	Schema         int           `json:"schema"`
	Started        time.Time     `json:"started"`
	LastComplete   time.Time     `json:"last_complete_verification,omitempty"`
	Attempts       uint64        `json:"check_attempts"`
	Observations   []Observation `json:"observations"`
	FirstViolation *Violation    `json:"first_violation,omitempty"`
	Events         EventCoverage `json:"file_events"`
}

// Monitor compares critical files against an operator-selected baseline.
type Monitor struct {
	mu             sync.Mutex
	files          map[string]string
	wall           time.Time
	monotonic      time.Time
	compromised    bool
	paths          []string
	identities     map[string]os.FileInfo
	observations   map[string]Observation
	lastComplete   time.Time
	attempts       uint64
	violation      *Violation
	eventLifecycle sync.Mutex
	events         eventBackend
	eventCoverage  EventCoverage
	eventStop      chan struct{}
	eventDone      chan struct{}
	failed         chan struct{}
}

// New verifies the complete baseline before acquisition may begin.
func New(files map[string]string) (*Monitor, error) {
	return NewContext(context.Background(), files)
}

// NewContext includes baseline reads in the caller's cancellation budget.
func NewContext(ctx context.Context, files map[string]string) (*Monitor, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(files) == 0 || len(files) > 128 {
		return nil, errors.New("runtime integrity baseline requires 1..128 pinned files")
	}
	copyFiles := map[string]string{}
	paths := []string{}
	observations := map[string]Observation{}
	for path, hash := range files {
		decoded, err := hex.DecodeString(hash)
		if err != nil || len(decoded) != 32 || hash != strings.ToLower(hash) || !filepath.IsAbs(path) || len(path) > 4096 {
			return nil, errors.New("invalid integrity baseline")
		}
		copyFiles[path] = hash
		paths = append(paths, path)
		observations[path] = Observation{Path: path, ExpectedSHA256: hash, Status: "NOT_CHECKED"}
	}
	sort.Strings(paths)
	now := time.Now()
	m := &Monitor{files: copyFiles, wall: now.UTC(), monotonic: now, paths: paths, identities: map[string]os.FileInfo{}, observations: observations}
	m.failed = make(chan struct{})
	m.eventCoverage = EventCoverage{Status: "NOT_STARTED", Backend: "NONE"}
	if e := m.CheckContext(ctx); e != nil {
		return m, e
	}
	return m, nil
}

// Check latches suspected tampering; it never silently repairs the baseline.
func (m *Monitor) Check() error {
	return m.CheckContext(context.Background())
}

// CheckContext observes cancellation between bounded file reads without mistaking it for tampering.
func (m *Monitor) CheckContext(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.checkLocked(ctx)
}

// AddContext enrolls accepted late-bound data without resetting earlier file
// identities, elapsed time or the first violation. Existing pins cannot change.
func (m *Monitor) AddContext(ctx context.Context, files map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.compromised {
		return ErrUntrusted
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(files) > 128 {
		return m.latch("BUDGET_EXCEEDED", "", "Additional component inventory exceeds 128 entries")
	}
	for path, hash := range files {
		decoded, err := hex.DecodeString(hash)
		if err != nil || len(decoded) != 32 || hash != strings.ToLower(hash) || !filepath.IsAbs(path) || len(path) > 4096 {
			return m.latch("INVALID_ADDITIONAL_PIN", path, "Accepted component provenance is invalid")
		}
		if previous, exists := m.files[path]; exists && previous != hash {
			return m.latch("PIN_CONFLICT", path, "An accepted component cannot replace an existing reviewed pin")
		}
	}
	count := len(m.files)
	for path := range files {
		if _, exists := m.files[path]; !exists {
			count++
		}
	}
	if count > 128 {
		return m.latch("BUDGET_EXCEEDED", "", "Additional components exceed the 128-file monitor budget")
	}
	if m.events != nil {
		if err := m.drainEventsLocked(); err != nil {
			return err
		}
		for path := range files {
			if err := ctx.Err(); err != nil {
				return err
			}
			if _, exists := m.files[path]; !exists {
				if err := m.events.Add(path); err != nil {
					return m.latch("EVENT_WATCH_SETUP_FAILED", path, "Late-bound component could not join the file event watch")
				}
			}
		}
	}
	for path, hash := range files {
		if _, exists := m.files[path]; !exists {
			m.files[path] = hash
			m.paths = append(m.paths, path)
			m.observations[path] = Observation{Path: path, ExpectedSHA256: hash, Status: "NOT_CHECKED"}
		}
	}
	sort.Strings(m.paths)
	return m.checkLocked(ctx)
}

func (m *Monitor) checkLocked(ctx context.Context) error {
	if m.compromised {
		return ErrUntrusted
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.drainEventsLocked(); err != nil {
		return err
	}
	m.attempts++
	var total int64
	for _, path := range m.paths {
		row := m.observations[path]
		limit := int64(1<<30) - total
		if limit > 256<<20 {
			limit = 256 << 20
		}
		sample, err := integrity.SampleFileLimit(ctx, path, limit)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		row.Checked = time.Now().UTC()
		if err != nil {
			row.Status = "UNREADABLE"
			row.ObservedSHA256, row.Size, row.Mode, row.Modified = "", -1, "", time.Time{}
			m.observations[path] = row
			return m.latch("FILE_UNREADABLE", path, err.Error())
		}
		row.ObservedSHA256, row.Size, row.Mode, row.Modified = sample.SHA256, sample.Size, sample.Mode, sample.Modified
		total += sample.Size
		if total > 1<<30 {
			row.Status = "BUDGET_EXCEEDED"
			m.observations[path] = row
			return m.latch("BUDGET_EXCEEDED", path, "Pinned component set exceeds the complete 1 GiB per-check budget; no sampling")
		}
		kind, detail := "", ""
		if sample.SHA256 != m.files[path] {
			kind, detail = "DIGEST_CHANGED", "Observed content disagrees with the reviewed SHA-256 pin"
		} else if previous := m.identities[path]; previous != nil {
			if !os.SameFile(previous, sample.Info) {
				kind, detail = "FILE_IDENTITY_CHANGED", "Path now refers to a different file, even though bytes match"
			} else if previous.Mode() != sample.Info.Mode() || !previous.ModTime().Equal(sample.Info.ModTime()) {
				kind, detail = "METADATA_CHANGED", "Pinned file permissions or modification time changed"
			}
		}
		row.Status = "UNCHANGED_WITHIN_SAMPLES"
		if kind != "" {
			row.Status = kind
		}
		m.observations[path] = row
		if kind != "" {
			return m.latch(kind, path, detail)
		}
		if m.identities[path] == nil {
			m.identities[path] = sample.Info
		}
	}
	elapsed := time.Since(m.monotonic)
	wallElapsed := time.Now().UTC().Sub(m.wall)
	difference := wallElapsed - elapsed
	if difference > 5*time.Second || difference < -5*time.Second {
		return m.latch("CLOCK_DISCONTINUITY", "", "Wall time diverged from monotonic elapsed time by more than five seconds")
	}
	if err := m.drainEventsLocked(); err != nil {
		return err
	}
	m.lastComplete = time.Now().UTC()
	return nil
}

func (m *Monitor) latch(kind, path, detail string) error {
	if m.compromised {
		return ErrUntrusted
	}
	if m.events != nil && m.eventCoverage.Status == "ACTIVE" {
		m.eventCoverage.Status = "FAILED"
	}
	m.compromised = true
	m.violation = &Violation{Kind: kind, Path: path, Detail: detail, At: time.Now().UTC(), AffectedAfter: m.lastComplete, MonotonicElapsedNS: int64(time.Since(m.monotonic)), WallElapsedNS: int64(time.Now().UTC().Sub(m.wall))}
	if m.failed != nil {
		close(m.failed)
	}
	return ErrUntrusted
}

// Snapshot returns independent copies so rendering cannot erase a latched violation.
func (m *Monitor) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := Snapshot{Schema: 1, Started: m.wall, LastComplete: m.lastComplete, Attempts: m.attempts, Observations: []Observation{}}
	result.Events = m.eventCoverage
	if m.events != nil {
		result.Events.Files, result.Events.Watches = m.events.Counts()
	}
	for _, path := range m.paths {
		result.Observations = append(result.Observations, m.observations[path])
	}
	if m.violation != nil {
		copy := *m.violation
		result.FirstViolation = &copy
	}
	return result
}
