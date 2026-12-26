//go:build linux && amd64

package process

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/scheduler"
)

type testCapacityObserver struct {
	available atomic.Int32
	calls     atomic.Int32
}

func (o *testCapacityObserver) Read(context.Context) (scheduler.Snapshot, error) {
	o.calls.Add(1)
	cpu := 20.0
	return scheduler.Snapshot{AvailableMemoryMiB: int(o.available.Load()), CPUPercent: &cpu, Cores: 8}, nil
}

func TestNativeCapacityWaitRecoveryAndCancellation(t *testing.T) {
	observer := &testCapacityObserver{}
	observer.available.Store(700)
	gate := nativeCapacity{observer: observer, interval: time.Millisecond, wait: time.Second}
	done := make(chan error, 1)
	go func() {
		release, err := gate.acquire(t.Context(), 3000)
		if err == nil {
			release()
			release()
		}
		done <- err
	}()
	for observer.calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	observer.available.Store(7200)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if gate.reserved != 0 || gate.active != 0 {
		t.Fatal("leaked native reservation")
	}
	first, err := gate.acquire(t.Context(), 3000)
	if err != nil {
		t.Fatal(err)
	}
	defer first()
	second, err := gate.acquire(t.Context(), 3000)
	if err != nil {
		t.Fatal(err)
	}
	defer second()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := gate.acquire(ctx, 1024); err != context.DeadlineExceeded {
		t.Fatal("third worker exceeded available memory or missed cancellation", err)
	}
}
func TestNativeCapacityTimeoutDoesNotHideRecovery(t *testing.T) {
	observer := &testCapacityObserver{}
	observer.available.Store(900)
	gate := nativeCapacity{observer: observer, interval: time.Millisecond, wait: 10 * time.Millisecond}
	if _, err := gate.acquire(t.Context(), 1024); err == nil {
		t.Fatal("low memory allowed scan")
	}
	observer.available.Store(4800)
	release, err := gate.acquire(t.Context(), 1024)
	if err != nil {
		t.Fatal("missed recovery", err)
	}
	release()
}

func TestNativeCapacityFiveSlotsThenBackpressure(t *testing.T) {
	observer := &testCapacityObserver{}
	observer.available.Store(24000)
	gate := nativeCapacity{observer: observer, interval: time.Millisecond, wait: time.Second}
	for range 5 {
		release, err := gate.acquire(t.Context(), 3200)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := gate.acquire(ctx, 128); err != context.DeadlineExceeded {
		t.Fatal("sixth worker admitted", err)
	}
}
