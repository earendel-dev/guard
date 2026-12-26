package scheduler

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fixtureObserver struct {
	pressure atomic.Int32
	observed chan struct{}
	calls    atomic.Int32
}

func (o *fixtureObserver) Read(context.Context) (Snapshot, error) {
	if o.calls.Add(1) == 1 && o.observed != nil {
		close(o.observed)
	}
	free := uint64(8192)
	cpu := float64(10)
	memory := 8192
	switch o.pressure.Load() {
	case 1:
		memory = 600
	case 2:
		cpu = 99
	case 3:
		free = 200
	case 4:
		return Snapshot{}, errors.New("fixture telemetry unavailable")
	}
	return Snapshot{At: time.Now().UTC(), Cores: 4, AvailableMemoryMiB: memory, DiskFreeMiB: &free, CPUPercent: &cpu}, nil
}

func TestAdaptivePressurePausesAndResumesWithoutDroppingJobs(t *testing.T) {
	for _, pressure := range []int32{1, 2, 3} {
		t.Run(string(rune('0'+pressure)), func(t *testing.T) {
			runner, _ := New(2, 1024)
			observer := &fixtureObserver{observed: make(chan struct{})}
			observer.pressure.Store(pressure)
			runner.Observer = observer
			runner.ReserveMemoryMiB = 512
			runner.ReserveDiskMiB = 256
			started := make(chan struct{})
			done := make(chan []Result, 1)
			go func() {
				done <- runner.Run(context.Background(), []Job{{ID: "bounded-offline-job", MemoryMiB: 128, DiskMiB: 64, Run: func(context.Context) error { close(started); return nil }}})
			}()
			<-observer.observed
			select {
			case <-started:
				t.Fatal("work started during resource pressure")
			case <-time.After(30 * time.Millisecond):
			}
			observer.pressure.Store(0)
			select {
			case results := <-done:
				if results[0].Status != "COMPLETED" {
					t.Fatal(results)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("work did not resume")
			}
			trace := runner.Trace()
			deferred, admitted := false, false
			for _, decision := range trace.Decisions {
				deferred = deferred || decision.Kind == "DEFERRED"
				admitted = admitted || decision.Kind == "ADMITTED"
			}
			if !deferred || !admitted {
				t.Fatal("pressure/resume record missing")
			}
		})
	}
}

func TestBudgetBoundsActualConcurrencyAndPreservesOrder(t *testing.T) {
	runner, _ := New(4, 128)
	runner.Parallel = 4
	release := make(chan struct{})
	started := make(chan struct{}, 3)
	done := make(chan []Result, 1)
	var active, peak atomic.Int32
	jobs := []Job{}
	for i := 0; i < 3; i++ {
		jobs = append(jobs, Job{ID: "bounded", MemoryMiB: 64, Run: func(ctx context.Context) error {
			current := active.Add(1)
			defer active.Add(-1)
			for old := peak.Load(); current > old; old = peak.Load() {
				if peak.CompareAndSwap(old, current) {
					break
				}
			}
			started <- struct{}{}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { done <- runner.Run(ctx, jobs) }()
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("independent jobs did not run concurrently")
		}
	}
	select {
	case <-started:
		t.Fatal("memory reservation overcommitted")
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	results := <-done
	if peak.Load() != 2 {
		t.Fatal("unexpected memory-constrained concurrency", peak.Load())
	}
	for _, result := range results {
		if result.Status != "COMPLETED" {
			t.Fatal(result)
		}
	}
}

func TestPriorityPanicIsolationAndCancellation(t *testing.T) {
	runner, _ := New(1, 256)
	order := make(chan string, 3)
	results := runner.Run(context.Background(), []Job{
		{ID: "low", MemoryMiB: 64, Priority: 1, Run: func(context.Context) error { order <- "low"; return nil }},
		{ID: "panic", MemoryMiB: 64, Priority: 50, Run: func(context.Context) error { order <- "panic"; panic("private fixture panic") }},
		{ID: "high", MemoryMiB: 64, Priority: 90, Run: func(context.Context) error { order <- "high"; return nil }},
	})
	for _, expected := range []string{"high", "panic", "low"} {
		if got := <-order; got != expected {
			t.Fatal("job priority ignored", got)
		}
	}
	if results[0].Status != "COMPLETED" || results[1].Status != "FAILED" || results[1].Error != "isolated job panic" || results[2].Status != "COMPLETED" {
		t.Fatal(results)
	}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	done := make(chan []Result, 1)
	var queued atomic.Bool
	go func() {
		done <- runner.Run(ctx, []Job{{ID: "running", MemoryMiB: 64, Run: func(ctx context.Context) error { close(started); <-ctx.Done(); return ctx.Err() }}, {ID: "queued", MemoryMiB: 64, Run: func(context.Context) error { queued.Store(true); return nil }}})
	}()
	<-started
	cancel()
	select {
	case results = <-done:
		if results[0].Status != "CANCELLED" || results[1].Status != "NOT_RUN" || queued.Load() {
			t.Fatal("cancellation admitted queued work", results)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled queue stranded")
	}
}

func TestUnknownTelemetryAndConcurrentBatchFailClosed(t *testing.T) {
	runner, _ := New(1, 256)
	observer := &fixtureObserver{}
	observer.pressure.Store(4)
	runner.Observer = observer
	runner.MaxAdmissionWait = time.Millisecond
	var called atomic.Bool
	results := runner.Run(context.Background(), []Job{{ID: "unknown-capacity", MemoryMiB: 64, Run: func(context.Context) error { called.Store(true); return nil }}})
	if called.Load() || results[0].Status != "NOT_RUN" || !strings.Contains(results[0].Error, "telemetry unavailable") {
		t.Fatal("unknown resource state bypassed admission", results)
	}
	runner.Observer = nil
	release := make(chan struct{})
	started := make(chan struct{})
	done := make(chan []Result, 1)
	go func() {
		done <- runner.Run(context.Background(), []Job{{ID: "owner", MemoryMiB: 64, Run: func(context.Context) error { close(started); <-release; return nil }}})
	}()
	<-started
	second := runner.Run(context.Background(), []Job{{ID: "second-batch", MemoryMiB: 64, Run: func(context.Context) error { called.Store(true); return nil }}})
	if second[0].Status != "BLOCKED" || called.Load() {
		t.Fatal("second batch bypassed instance reservations", second)
	}
	close(release)
	if first := <-done; first[0].Status != "COMPLETED" {
		t.Fatal(first)
	}
}

func TestCriticalPriorityDoesNotBypassMemoryFloor(t *testing.T) {
	runner, _ := New(4, 1024)
	runner.ReserveMemoryMiB = 512
	runner.ReserveDiskMiB = 256
	observer := &fixtureObserver{}
	observer.pressure.Store(1)
	snapshot, _ := observer.Read(context.Background())
	if ok, _ := runner.admission(snapshot, Job{MemoryMiB: 128, DiskMiB: 1, Priority: 100}, 0, 0, 0); ok {
		t.Fatal("critical priority bypassed memory floor")
	}
	observer.pressure.Store(2)
	snapshot, _ = observer.Read(context.Background())
	if ok, _ := runner.admission(snapshot, Job{MemoryMiB: 128, DiskMiB: 1, Priority: 100}, 0, 0, 0); !ok {
		t.Fatal("essential job blocked solely by CPU pressure")
	}
}

func TestCancellationRetainsCompletedResultAndNotificationsCanInspectTrace(t *testing.T) {
	runner, _ := New(1, 256)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var notifications atomic.Int32
	runner.Notify = func(Decision) { _ = runner.Trace(); notifications.Add(1) }
	results := runner.Run(ctx, []Job{{ID: "finished", MemoryMiB: 64, Run: func(context.Context) error { cancel(); return nil }}, {ID: "not-started", MemoryMiB: 64, Run: func(context.Context) error { t.Error("queued work started after cancellation"); return nil }}})
	if results[0].Status != "COMPLETED" || results[0].Finished.IsZero() || results[1].Status != "NOT_RUN" {
		t.Fatal("completed result lost through cancellation", results)
	}
	if notifications.Load() == 0 {
		t.Fatal("scheduler did not publish decisions")
	}
}

func TestOversizedBatchIsRejectedBeforeWorkerAllocation(t *testing.T) {
	runner, _ := New(1, 256)
	results := runner.Run(context.Background(), make([]Job, 4097))
	if len(results) != 1 || results[0].ID != "batch" || results[0].Status != "BLOCKED" || !strings.Contains(results[0].Error, "no jobs admitted") {
		t.Fatal("oversized batch expanded into unbounded per-job state", len(results))
	}
}

func TestLiveWorkerLimitRestoresParallelism(t *testing.T) {
	cpu, stall := 20.0, 0.0
	s := Snapshot{AvailableMemoryMiB: 8192, Cores: 8, CPUPercent: &cpu, MemoryStallPercent: &stall}
	for _, tc := range []struct {
		available int
		pressure  float64
		cpu       float64
		want      int
	}{
		{8192, 0, 20, 2}, {2400, 0, 20, 1}, {8192, 6, 20, 1}, {8192, 0, 90, 1}, {8192, 0, 20, 2},
	} {
		s.AvailableMemoryMiB, stall, cpu = tc.available, tc.pressure, tc.cpu
		if got := s.WorkerLimit(2, 512); got != tc.want {
			t.Fatalf("unexpected worker limit %d for %+v", got, tc)
		}
	}
}
