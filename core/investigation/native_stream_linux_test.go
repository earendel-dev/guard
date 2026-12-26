//go:build linux && amd64

package investigation

import (
	"context"
	"fmt"
	"testing"

	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/scheduler"
	"github.com/earendel-dev/guard/core/vault"
)

// More than ten plans must share one admission queue, and finished scanner
// artifacts must already be readable before awaiting the last straggler.
func TestNativeQueueStreamsReceiptsAcrossFormerBoundary(t *testing.T) {
	c := syntheticDEXScanConfig(t, t.TempDir())
	v, err := vault.New(c.EvidenceRoot, c.KeyRoot)
	if err != nil {
		t.Fatal(err)
	}
	var plans []nativePlan
	for i := range 12 {
		name := fmt.Sprintf("fixture.%04d.dex", i)
		data := []byte("dex\n035\x00GUARD_SYNTHETIC_DEX")
		if err := v.Put(name, data); err != nil {
			t.Fatal(err)
		}
		plans = append(plans, nativePlan{names: []string{name}, size: int64(len(data)), record: fmt.Sprintf("native.schedule.%04d.json", i), output: &nativeOutput{i, "native", "b"}})
	}
	admitted, progress, initialPending := 0, 0, 0
	batches, err := runNativeFileQueue(t.Context(), c, v, plans, func(d scheduler.Decision) {
		if d.Kind == "ADMITTED" {
			if admitted == 0 {
				initialPending = d.Pending
			}
			admitted++
		}
	}, func(count int) {
		if count == 0 {
			return
		}
		if count != progress+1 || len(v.Entries) < len(plans)+count*len(c.NativeEngines) {
			t.Fatalf("progress without durable result: %d", count)
		}
		progress = count
	})
	if err != nil || initialPending != 35 || admitted != 36 || progress != 12 {
		t.Fatalf("initial=%d admitted=%d progress=%d err=%v", initialPending, admitted, progress, err)
	}
	for i, b := range batches {
		if len(b.Results) > 0 || len(b.receipts) != 3 {
			t.Fatalf("unexpected retained outputs in batch %d", i)
		}
		for _, engine := range c.NativeEngines {
			result, receipt, err := b.readResult(v, engine.Kind)
			if err != nil || result.Status != "COMPLETED" || receipt.name != fmt.Sprintf("native.%s.%04d.json", engine.Kind, i) || len(result.Artifacts) != 1 || result.Artifacts[0].Artifact != plans[i].names[0] || len(result.Findings) != 1 || result.Findings[0].ID != fmt.Sprintf("%s-b%04d-0", engine.Kind, i) {
				t.Fatalf("receipt %d/%s: %v", i, engine.Kind, err)
			}
		}
	}
}

func TestNativeQueueRetainsReceiptsOnCancel(t *testing.T) {
	c := syntheticDEXScanConfig(t, t.TempDir())
	v, err := vault.New(c.EvidenceRoot, c.KeyRoot)
	if err != nil {
		t.Fatal(err)
	}
	c.NativeEngines = []engines.CapturedConfig{c.NativeEngines[0]}
	c.Scheduling = &scheduler.Policy{MemoryMiB: 1500}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var plans []nativePlan
	for i := 0; i < 4; i++ {
		name := fmt.Sprintf("test.%d.dex", i)
		if err := v.Put(name, []byte("inert")); err != nil {
			t.Fatal(err)
		}
		plans = append(plans, nativePlan{names: []string{name}, size: 5, record: fmt.Sprintf("native.schedule.%04d.json", i), output: &nativeOutput{i, "native", "b"}})
	}
	batches, err := runNativeFileQueue(ctx, c, v, plans, nil, func(n int) {
		if n > 0 {
			cancel()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range batches {
		result, _, err := b.readResult(v, "yara")
		if err != nil || i == 0 && result.Status != "COMPLETED" || i > 0 && (b.Scheduling["yara"].Status != "NOT_RUN" || result.Status != "") {
			t.Fatalf("incorrect cancelled outcome %d: %s %v", i, result.Status, err)
		}
	}
}
