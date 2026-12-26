//go:build linux && amd64

package investigation

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/scheduler"
	"github.com/earendel-dev/guard/core/vault"
)

func TestNativeWindowRejectsUnauthenticatedInput(t *testing.T) {
	v, err := vault.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := Config{PythonSandbox: &process.SandboxConfig{}, NativeEngines: []engines.CapturedConfig{{Kind: "yara"}}}
	if _, err := runNativeWindow(t.Context(), c, v, []nativePlan{{names: []string{"absent.apk"}, record: "missing.json"}}, nil, nil); err == nil || len(v.Entries) != 0 {
		t.Fatal("missing original must stop analysis")
	}
}

func TestNativeWindowCancellationAndReservations(t *testing.T) {
	for _, blocked := range []bool{true, false} {
		v, err := vault.New(t.TempDir(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		c := Config{PythonSandbox: &process.SandboxConfig{}, NativeEngines: []engines.CapturedConfig{{Kind: "yara"}, {Kind: "clamav"}}}
		if blocked {
			c.Scheduling = &scheduler.Policy{MemoryMiB: 128}
		}
		plans := make([]nativePlan, nativeWindow)
		for i := range plans {
			name := fmt.Sprintf("evidence-%d.bin", i)
			if err := v.Put(name, []byte("fixture")); err != nil {
				t.Fatal(err)
			}
			plans[i] = nativePlan{names: []string{name}, size: 7, record: fmt.Sprintf("schedule-%d.json", i)}
		}
		ctx, cancel := context.WithCancel(t.Context())
		launched := 0
		batches, err := runNativeWindow(ctx, c, v, plans, func(d scheduler.Decision) {
			if d.Kind == "ADMITTED" {
				launched++
				cancel()
			}
		}, nil)
		cancel()
		if err != nil || len(batches) != len(plans) {
			t.Fatal(err)
		}
		if blocked && launched != 0 || !blocked && launched != 1 {
			t.Fatalf("admitted %d", launched)
		}
		for i, b := range batches {
			raw, err := v.ReadVerified(plans[i].record)
			var stored struct{ Trace scheduler.Trace }
			if err != nil || json.Unmarshal(raw, &stored) != nil || len(stored.Trace.Results) != 2 || len(b.Results) != 0 {
				t.Fatal("incorrect window attribution", i, err)
			}
			for j, r := range stored.Trace.Results {
				if r.ID != c.NativeEngines[j].Kind || blocked && r.Status != "BLOCKED" || !blocked && r.Status != "CANCELLED" && r.Status != "NOT_RUN" {
					t.Fatal(r)
				}
			}
		}
	}
}

func TestNativeWindowActualScanners(t *testing.T) {
	c := syntheticDEXScanConfig(t, t.TempDir())
	v, err := vault.New(c.EvidenceRoot, c.KeyRoot)
	if err != nil {
		t.Fatal(err)
	}
	plans := make([]nativePlan, 6)
	for i := range plans {
		name := fmt.Sprintf("input.%04d.dex", i)
		data := []byte("dex\n035\x00GUARD_SYNTHETIC_DEX")
		if i%2 != 0 {
			data = []byte("inert")
		}
		if err := v.Put(name, data); err != nil {
			t.Fatal(err)
		}
		plans[i] = nativePlan{names: []string{name}, size: int64(len(data)), record: fmt.Sprintf("native.schedule.%04d.json", i)}
	}
	peak, finished := 0, 0
	batches, err := runNativeWindow(t.Context(), c, v, plans, func(d scheduler.Decision) { peak = max(peak, d.Running) }, func(done int) {
		if done != finished+1 {
			t.Error("unexpected progress", done)
		}
		finished = done
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("peak %d, completed groups %d", peak, finished)
	if peak < 1 || peak > scheduler.MaxWorkers || finished != len(plans) {
		t.Fatal("worker or progress bound")
	}
	for i, b := range batches {
		if !b.Stored || len(b.Results) != 3 || len(b.Trace.Results) != 3 {
			t.Fatal("missing engine", i)
		}
		for _, engine := range c.NativeEngines {
			out := b.Results[engine.Kind]
			if out.Status != "COMPLETED" || len(out.Artifacts) != 1 || out.Artifacts[0].Artifact != plans[i].names[0] || (i%2 == 0) != (len(out.Findings) > 0) {
				t.Fatalf("batch %d engine %s status %s findings %d", i, engine.Kind, out.Status, len(out.Findings))
			}
		}
	}
}
