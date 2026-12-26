package scheduler

import (
	"testing"
	"time"
)

func TestAdmissionReusesOnlyRecentValidCPU(t *testing.T) {
	var o HostObserver
	c := hostCounters{cpuTotal: 100, cpuIdle: 90, cpuKnown: true}
	start := time.Now()
	if o.sampleCPU(start, c) != nil {
		t.Fatal("unknown initial load")
	}
	c.cpuTotal += 100
	c.cpuIdle += 75
	load := o.sampleCPU(start.Add(100*time.Millisecond), c)
	if load == nil || *load != 25 {
		t.Fatal("missing delta")
	}
	*load = 0
	if fresh := o.sampleCPU(start.Add(180*time.Millisecond), c); fresh == nil || *fresh != 25 {
		t.Fatal("cached value lost or shared")
	}
	if o.sampleCPU(start.Add(220*time.Millisecond), c) != nil {
		t.Fatal("stale load reused")
	}
	c.cpuTotal += 100
	if busy := o.sampleCPU(start.Add(340*time.Millisecond), c); busy == nil || *busy != 100 {
		t.Fatal("busy CPU not detected")
	}
	c.cpuTotal--
	if o.sampleCPU(start.Add(355*time.Millisecond), c) != nil {
		t.Fatal("counter reset ignored")
	}
}
func TestQueuePressureAndRecovery(t *testing.T) {
	load := 10.
	host := Snapshot{Cores: 12, AvailableMemoryMiB: 16384, CPUPercent: &load}
	for _, tc := range []struct {
		busy float64
		want int
	}{{79, 5}, {80, 1}, {95, 1}, {10, 5}} {
		load = tc.busy
		if got := host.WorkerLimit(MaxWorkers, 512); got != tc.want {
			t.Fatalf("load %.0f slots %d", load, got)
		}
	}
	if _, err := New(MaxWorkers+1, 24000); err == nil {
		t.Fatal("oversized worker pool accepted")
	}
}
