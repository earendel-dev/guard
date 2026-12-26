//go:build linux && amd64

package process

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/earendel-dev/guard/core/scheduler"
)

// Independent import and analysis paths share an in-process limit. This
// second check includes cgroup headroom and runs before creating snapshots.
var nativeSlots = nativeCapacity{observer: scheduler.NewHostObserver("/"), wait: 30 * time.Second, interval: 250 * time.Millisecond}

type nativeCapacity struct {
	mu               sync.Mutex
	observer         scheduler.Observer
	wait, interval   time.Duration
	active, reserved int
	retryAfter       time.Time
}

func (c *nativeCapacity) acquire(ctx context.Context, required int) (func(), error) {
	if required <= 0 {
		return nil, errors.New("invalid native worker memory reservation")
	}
	deadline := time.Now().Add(c.wait)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.mu.Lock()
		sample, err := c.observer.Read(ctx)
		if err != nil {
			c.mu.Unlock()
			return nil, err
		}
		limit := sample.WorkerLimit(scheduler.MaxWorkers, 512)
		pressure := sample.MemoryStallPercent != nil && *sample.MemoryStallPercent >= 20
		if !pressure && c.active < limit && required <= sample.AvailableMemoryMiB-512-c.reserved && ctx.Err() == nil {
			c.active++
			c.reserved += required
			c.retryAfter = time.Time{}
			c.mu.Unlock()
			return sync.OnceFunc(func() {
				c.mu.Lock()
				c.active--
				c.reserved -= required
				c.mu.Unlock()
			}), nil
		}
		now := time.Now()
		// One exhausted wait should not add thirty seconds to every imported file
		// on a machine that cannot fit the scanner. Recheck RAM even in cooldown.
		exhausted := !now.Before(deadline)
		cooling := now.Before(c.retryAfter) && c.active == 0
		if exhausted && c.active == 0 {
			c.retryAfter = now.Add(30 * time.Second)
		}
		c.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if exhausted || cooling {
			return nil, errors.New("insufficient native scanner capacity after bounded wait; RAM or worker slots unavailable")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(min(c.interval, time.Until(deadline))):
		}
	}
}
