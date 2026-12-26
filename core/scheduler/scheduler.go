// Package scheduler bounds independent offline jobs and serializes named resources.
package scheduler

import (
	"context"
	"errors"
	"sync"
	"time"
)

// MaxWorkers caps the file scanner pool even when many cores are idle.
const MaxWorkers = 5

// Job declares its resource reservation and a cancellation-aware operation.
type Job struct {
	ID        string
	Resource  string
	MemoryMiB int
	DiskMiB   int
	Priority  int
	Run       func(context.Context) error
}

// Result isolates a failed or panicking operation from unrelated tasks.
type Result struct {
	ID       string    `json:"id"`
	Status   string    `json:"status"`
	Error    string    `json:"error,omitempty"`
	Started  time.Time `json:"started,omitempty"`
	Finished time.Time `json:"finished,omitempty"`
}

// Scheduler applies concurrency and reservation ceilings before starting jobs.
type Scheduler struct {
	Notify           func(Decision)
	Parallel         int
	MemoryMiB        int
	Observer         Observer
	ReserveMemoryMiB int
	ReserveDiskMiB   int
	MaxAdmissionWait time.Duration
	mu               sync.Mutex
	active           bool
	trace            Trace
}

// New bounds workers and reservations; per-process hard limits live in the runner.
func New(parallel, memoryMiB int) (*Scheduler, error) {
	if parallel < 1 || parallel > MaxWorkers {
		return nil, errors.New("invalid worker limit")
	}
	if memoryMiB < 64 || memoryMiB > 1<<20 {
		return nil, errors.New("memory budget too small")
	}
	return &Scheduler{Parallel: parallel, MemoryMiB: memoryMiB, MaxAdmissionWait: 30 * time.Second, trace: Trace{Policy: Policy{MemoryMiB: memoryMiB}}}, nil
}

// Run schedules within configured reservations and contains ordinary job panics.
func (s *Scheduler) Run(ctx context.Context, jobs []Job) []Result {
	return s.dispatch(ctx, jobs)
}
