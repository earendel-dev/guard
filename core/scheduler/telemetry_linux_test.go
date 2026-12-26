//go:build linux

package scheduler

import (
	"context"
	"testing"
)

func TestBoundedKernelMetricParsingAndUnknownValues(t *testing.T) {
	if got, err := memoryAvailable([]byte("MemTotal: 8192000 kB\nMemAvailable: 4096000 kB\n")); err != nil || got != 4000 {
		t.Fatal(got, err)
	}
	for _, raw := range []string{"MemFree: 8192 kB", "MemAvailable: -1 kB", "MemAvailable: 8192 MB", "MemAvailable: 8192 kB\nMemAvailable: 8192 kB", "MemAvailable: 18446744073709551616 kB"} {
		if _, err := memoryAvailable([]byte(raw)); err == nil {
			t.Fatal("invalid memory metric accepted", raw)
		}
	}
	if total, idle, ok := cpuCounters([]byte("cpu 10 0 10 80 0 0 0 0 10 0\n")); !ok || total != 100 || idle != 80 {
		t.Fatal("guest CPU time double counted", total, idle, ok)
	}
	for _, raw := range []string{"cpu 1 2", "cpu -1 0 0 1", "cpu 18446744073709551615 1 1 1"} {
		if _, _, ok := cpuCounters([]byte(raw)); ok {
			t.Fatal("invalid CPU metric accepted", raw)
		}
	}
	if metric := memoryStall([]byte("some avg10=30 avg60=0\nfull avg10=21.5 avg60=0\n")); metric == nil || *metric != 21.5 {
		t.Fatal(metric)
	}
	for _, raw := range []string{"some avg10=20", "full avg10=NaN", "full avg10=Inf", "full avg10=-1", "full avg10=101"} {
		if metric := memoryStall([]byte(raw)); metric != nil {
			t.Fatal("unknown memory pressure became a measured value", raw)
		}
	}
}

func TestActualReadOnlyHostObserver(t *testing.T) {
	observer := NewHostObserver(t.TempDir())
	snapshot, err := observer.Read(context.Background())
	if err != nil || snapshot.AvailableMemoryMiB <= 0 || snapshot.DiskFreeMiB == nil || snapshot.Cores <= 0 {
		t.Fatal(snapshot, err)
	}
	if snapshot.CPUPercent != nil {
		t.Fatal("first CPU sample falsely measured utilization")
	}
	if snapshot.IOReadMiBPerSecond != nil || snapshot.IOWriteMiBPerSecond != nil {
		t.Fatal("unsupported I/O metric invented")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = observer.Read(ctx); err == nil {
		t.Fatal("cancelled observation performed")
	}
}
