package scheduler

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestResourceSerialization prevents concurrent access to the same phone resource.
func TestResourceSerialization(t *testing.T) {
	s, _ := New(4, 256)
	var active atomic.Int32
	jobs := []Job{}
	for i := 0; i < 12; i++ {
		jobs = append(jobs, Job{ID: "read", Resource: "phone", MemoryMiB: 32, Run: func(context.Context) error {
			if active.Add(1) != 1 {
				t.Error("concurrent device access")
			}
			time.Sleep(time.Millisecond)
			active.Add(-1)
			return nil
		}})
	}
	results := s.Run(context.Background(), jobs)
	for _, r := range results {
		if r.Status != "COMPLETED" {
			t.Fatal(r)
		}
	}
	r := s.Run(context.Background(), []Job{{ID: "panic", MemoryMiB: 32, Run: func(context.Context) error { panic("fixture") }}, {ID: "huge", MemoryMiB: 9999}})
	if r[0].Status != "FAILED" || r[1].Status != "BLOCKED" {
		t.Fatal(r)
	}
}
