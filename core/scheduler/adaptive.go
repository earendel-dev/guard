package scheduler

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"
)

type Policy struct {
	MemoryMiB int `json:"memory_mib"`
}

type Decision struct {
	At          time.Time `json:"at"`
	Kind        string    `json:"kind"`
	Job         string    `json:"job,omitempty"`
	Running     int       `json:"running"`
	ReservedMiB int       `json:"reserved_mib"`
	Pending     int       `json:"pending"`
	Reason      string    `json:"reason,omitempty"`
	Snapshot    *Snapshot `json:"snapshot,omitempty"`
}
type Trace struct {
	Schema           int        `json:"schema"`
	Policy           Policy     `json:"policy"`
	Parallel         int        `json:"parallel"`
	Decisions        []Decision `json:"decisions"`
	DroppedDecisions int        `json:"dropped_decisions"`
	Results          []Result   `json:"results"`
}

func NewAdaptive(ctx context.Context, parallel int, policy Policy, storageRoot string) (*Scheduler, error) {
	observer := NewHostObserver(storageRoot)
	_, err := observer.Read(ctx)
	if err != nil {
		return nil, err
	}
	budget := policy.MemoryMiB
	if budget == 0 {
		// Keep only the policy ceiling fixed. A transient shortage at session
		// start must be retried against a new snapshot, not block the job forever.
		budget = 4096
	}
	scheduler, err := New(parallel, budget)
	if err != nil {
		return nil, err
	}
	scheduler.Observer = observer
	scheduler.ReserveMemoryMiB = 512
	scheduler.MaxAdmissionWait = 90 * time.Second
	scheduler.ReserveDiskMiB = 256
	return scheduler, nil
}

func (s *Scheduler) Trace() Trace {
	s.mu.Lock()
	defer s.mu.Unlock()
	copy := s.trace
	copy.Decisions = append([]Decision(nil), s.trace.Decisions...)
	copy.Results = append([]Result(nil), s.trace.Results...)
	return copy
}
func (s *Scheduler) record(decision Decision) {
	s.mu.Lock()
	if len(s.trace.Decisions) >= 2048 {
		s.trace.DroppedDecisions++
	} else {
		s.trace.Decisions = append(s.trace.Decisions, decision)
	}
	notify := s.Notify
	s.mu.Unlock()
	if notify != nil {
		notify(decision)
	}
}

func (s *Scheduler) admission(snapshot Snapshot, job Job, running, memory, disk int) (bool, string) {
	if snapshot.AvailableMemoryMiB <= 0 || snapshot.DiskFreeMiB == nil {
		return false, "required resource telemetry unknown"
	}
	if s.ReserveMemoryMiB < 0 || memory > snapshot.AvailableMemoryMiB-s.ReserveMemoryMiB || job.MemoryMiB > snapshot.AvailableMemoryMiB-s.ReserveMemoryMiB-memory {
		return false, "available memory backpressure"
	}
	if s.ReserveDiskMiB < 0 || uint64(job.DiskMiB+disk+s.ReserveDiskMiB) > *snapshot.DiskFreeMiB {
		return false, "evidence-volume free-space backpressure"
	}
	if snapshot.MemoryStallPercent != nil && *snapshot.MemoryStallPercent >= 20 && job.Priority < 90 {
		return false, "critical kernel memory-stall pressure"
	}
	if snapshot.CPUPercent != nil && *snapshot.CPUPercent >= 95 && job.Priority < 90 {
		return false, "critical CPU pressure"
	}
	parallel := snapshot.WorkerLimit(s.Parallel, s.ReserveMemoryMiB)
	if running >= parallel {
		return false, "adaptive concurrency backpressure"
	}
	return true, ""
}

type completedJob struct {
	index  int
	result Result
}

// dispatch launches bounded workers only after admission; waiting jobs never own goroutines.
func (s *Scheduler) dispatch(ctx context.Context, jobs []Job) []Result {
	if len(jobs) > 4096 {
		return []Result{{ID: "batch", Status: "BLOCKED", Error: "job count exceeds the 4096-item batch limit; no jobs admitted"}}
	}
	results := make([]Result, len(jobs))
	blockAll := func(reason string) []Result {
		for i, job := range jobs {
			results[i] = Result{ID: job.ID, Status: "BLOCKED", Error: reason}
		}
		return results
	}
	if len(jobs) > 4096 || s.Parallel < 1 || s.Parallel > 64 || s.MemoryMiB < 64 || s.MemoryMiB > 1<<20 {
		return blockAll("invalid scheduler bounds")
	}
	s.mu.Lock()
	if s.active {
		s.mu.Unlock()
		return blockAll("scheduler instance already owns an active batch")
	}
	s.active = true
	policy := s.trace.Policy
	s.trace = Trace{Schema: 1, Policy: policy, Parallel: s.Parallel, Decisions: []Decision{}, Results: []Result{}}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.active = false
		s.trace.Results = append([]Result(nil), results...)
		s.mu.Unlock()
	}()
	pending := []int{}
	for i, job := range jobs {
		if job.Run == nil || len(job.ID) == 0 || len(job.ID) > 128 || len(job.Resource) > 128 || job.MemoryMiB <= 0 || job.DiskMiB < 0 || job.DiskMiB > 1<<20 || job.Priority < 0 || job.Priority > 100 {
			results[i] = Result{ID: job.ID, Status: "BLOCKED", Error: "invalid or excessive resource request"}
		} else if job.MemoryMiB > s.MemoryMiB {
			results[i] = Result{ID: job.ID, Status: "BLOCKED", Error: fmt.Sprintf("worker requires a %d MiB reservation; configured budget is %d MiB", job.MemoryMiB, s.MemoryMiB)}
		} else {
			pending = append(pending, i)
		}
	}
	sort.SliceStable(pending, func(i, j int) bool { return jobs[pending[i]].Priority > jobs[pending[j]].Priority })
	completed := make(chan completedJob, s.Parallel)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	resources := map[string]bool{}
	running, memory, disk := 0, 0, 0
	cancelSignal := ctx.Done()
	var blockedSince, lastObservation time.Time
	maxWait := s.MaxAdmissionWait
	if maxWait <= 0 {
		maxWait = 30 * time.Second
	}
	for len(pending) > 0 || running > 0 {
		if ctx.Err() != nil {
			for _, index := range pending {
				results[index] = Result{ID: jobs[index].ID, Status: "NOT_RUN", Error: "cancelled before resource admission"}
			}
			pending = nil
			cancelSignal = nil
		}
		var snapshot Snapshot
		var observationError error
		if s.Observer != nil && (len(pending) > 0 || running > 0 && time.Since(lastObservation) >= 2*time.Second) {
			snapshot, observationError = s.Observer.Read(ctx)
			// Keep admission responsive while bounding trace and UI updates.
			if time.Since(lastObservation) >= 2*time.Second {
				lastObservation = time.Now()
				copy := snapshot
				s.record(Decision{At: lastObservation.UTC(), Kind: "OBSERVATION", Running: running, ReservedMiB: memory, Pending: len(pending), Snapshot: &copy})
			}
		}
		launched := false
		reason := "configured reservation or named-resource backpressure"
		for position := 0; position < len(pending) && running < s.Parallel; {
			index := pending[position]
			job := jobs[index]
			if memory > s.MemoryMiB-job.MemoryMiB || (job.Resource != "" && resources[job.Resource]) {
				position++
				continue
			}
			if s.Observer != nil {
				if observationError != nil {
					reason = "required host telemetry unavailable"
					position++
					continue
				}
				if ok, why := s.admission(snapshot, job, running, memory, disk); !ok {
					reason = why
					position++
					continue
				}
			}
			if ctx.Err() != nil {
				break
			}
			pending = append(pending[:position], pending[position+1:]...)
			running++
			memory += job.MemoryMiB
			disk += job.DiskMiB
			if job.Resource != "" {
				resources[job.Resource] = true
			}
			launched = true
			s.record(Decision{At: time.Now().UTC(), Kind: "ADMITTED", Snapshot: &snapshot, Job: job.ID, Running: running, ReservedMiB: memory, Pending: len(pending)})
			go func(index int, job Job) {
				result := Result{ID: job.ID, Status: "COMPLETED", Started: time.Now().UTC()}
				func() {
					defer func() {
						if recover() != nil {
							result.Status = "FAILED"
							result.Error = "isolated job panic"
						}
					}()
					if err := job.Run(ctx); err != nil {
						result.Status = "FAILED"
						result.Error = err.Error()
						if errors.Is(err, context.Canceled) {
							result.Status = "CANCELLED"
						}
					}
				}()
				result.Finished = time.Now().UTC()
				completed <- completedJob{index, result}
			}(index, job)
		}
		if len(pending) > 0 && running == 0 && !launched {
			if blockedSince.IsZero() {
				blockedSince = time.Now()
				s.record(Decision{At: time.Now().UTC(), Kind: "DEFERRED", Pending: len(pending), Reason: reason})
			}
			if time.Since(blockedSince) >= maxWait {
				for _, index := range pending {
					results[index] = Result{ID: jobs[index].ID, Status: "NOT_RUN", Error: reason + "; admission wait limit reached"}
				}
				pending = nil
			}
		} else {
			blockedSince = time.Time{}
		}
		if len(pending) == 0 && running == 0 {
			break
		}
		select {
		case completion := <-completed:
			job := jobs[completion.index]
			results[completion.index] = completion.result
			running--
			memory -= job.MemoryMiB
			disk -= job.DiskMiB
			delete(resources, job.Resource)
			s.record(Decision{At: time.Now().UTC(), Kind: "FINISHED", Job: job.ID, Running: running, ReservedMiB: memory, Pending: len(pending), Reason: completion.result.Status})
		case <-cancelSignal:
		case <-ticker.C:
		}
	}
	return results
}

// WorkerLimit reduces concurrency during memory or CPU pressure without
// terminating work already in progress. Actual reservations are checked separately.
func (snapshot Snapshot) WorkerLimit(parallel, reserveMiB int) int {

	if snapshot.Cores > 0 && parallel > snapshot.Cores {
		parallel = snapshot.Cores
	}
	if snapshot.CPUPercent == nil || *snapshot.CPUPercent >= 80 {
		parallel = 1
	}
	// Slow down before pressure becomes severe. Running workers finish
	// normally. The next observation can restore concurrency.
	if snapshot.MemoryStallPercent != nil && *snapshot.MemoryStallPercent >= 5 || snapshot.AvailableMemoryMiB-reserveMiB < 2048 {
		parallel = 1
	}
	return parallel
}
