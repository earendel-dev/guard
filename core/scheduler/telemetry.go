package scheduler

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"time"
)

// Snapshot is read-only host telemetry, never independent host attestation.
// Nil metrics are unknown, not zero utilization or infinite capacity.
type Snapshot struct {
	At                  time.Time `json:"at"`
	Cores               int       `json:"cores"`
	AvailableMemoryMiB  int       `json:"available_memory_mib"`
	DiskFreeMiB         *uint64   `json:"disk_free_mib,omitempty"`
	CPUPercent          *float64  `json:"cpu_percent,omitempty"`
	MemoryStallPercent  *float64  `json:"memory_stall_percent,omitempty"`
	IOReadMiBPerSecond  *float64  `json:"io_read_mib_per_second,omitempty"`
	IOWriteMiBPerSecond *float64  `json:"io_write_mib_per_second,omitempty"`
}
type Observer interface {
	Read(context.Context) (Snapshot, error)
}

type hostCounters struct {
	availableMiB      int
	diskMiB           *uint64
	cpuTotal, cpuIdle uint64
	cpuKnown          bool
	memoryStall       *float64
}
type HostObserver struct {
	mu         sync.Mutex
	path       string
	previous   hostCounters
	previousAt time.Time
	lastCPU    *float64
}

func NewHostObserver(storagePath string) *HostObserver { return &HostObserver{path: storagePath} }

func (o *HostObserver) Read(ctx context.Context) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	counters, err := readHostCounters(o.path)
	if err != nil {
		return Snapshot{}, err
	}
	if err = ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	cores := runtime.GOMAXPROCS(0)
	if cores > runtime.NumCPU() {
		cores = runtime.NumCPU()
	}
	if cores < 1 {
		cores = 1
	}
	snapshot := Snapshot{At: now.UTC(), Cores: cores, AvailableMemoryMiB: counters.availableMiB, DiskFreeMiB: counters.diskMiB, MemoryStallPercent: counters.memoryStall}
	snapshot.CPUPercent = o.sampleCPU(now, counters)
	if snapshot.AvailableMemoryMiB <= 0 || snapshot.DiskFreeMiB == nil {
		return snapshot, errors.New("required host capacity metrics unavailable")
	}
	return snapshot, nil
}

// sampleCPU runs under the observer lock. Admissions within a sampling
// interval share the last measured load, but always check fresh memory.
func (o *HostObserver) sampleCPU(now time.Time, c hostCounters) *float64 {
	prev := o.previous
	valid := c.cpuKnown && prev.cpuKnown && c.cpuTotal >= prev.cpuTotal && c.cpuIdle >= prev.cpuIdle
	if !valid || c.cpuIdle-prev.cpuIdle > c.cpuTotal-prev.cpuTotal {
		o.previous, o.previousAt, o.lastCPU = c, now, nil
		return nil
	}
	if now.Sub(o.previousAt) >= 100*time.Millisecond {
		o.previous, o.previousAt, o.lastCPU = c, now, nil
		if c.cpuTotal > prev.cpuTotal {
			total, idle := c.cpuTotal-prev.cpuTotal, c.cpuIdle-prev.cpuIdle
			busy := 100 * float64(total-idle) / float64(total)
			o.lastCPU = &busy
		}
	}
	if o.lastCPU == nil {
		return nil
	}
	value := *o.lastCPU
	return &value
}
