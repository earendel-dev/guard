package investigation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"time"

	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/scheduler"
	"github.com/earendel-dev/guard/core/vault"
)

type nativeBatch struct {
	Results    map[string]engines.CapturedResult
	Scheduling map[string]scheduler.Result
	Trace      scheduler.Trace
	Failure    string
	Stored     bool
	receipts   map[string]nativeReceipt
}

// File queues hold only plans and encrypted result references. Limit each
// dispatch to 768 jobs even with all three engines enabled.
const nativeWindow = 256

type nativePlan struct {
	source *vault.Vault // Read-only historical input, independent of the result vault.
	sealed func(string, []engines.ArtifactScan)
	record string
	output *nativeOutput
	names  []string
	file   *apkSignatureInput
	direct map[string][]byte
	size   int64
}

type nativeOutput struct {
	index         int
	prefix        string
	findingPrefix string
}

type nativeReceipt struct {
	name   string
	digest string
}

// Called by the scheduler's single notification loop after the worker
// publishes its result. Only the coordinator writes to the original vault.
func (b *nativeBatch) persist(v *vault.Vault, spec nativeOutput, kind string, result engines.CapturedResult) error {
	name := fmt.Sprintf("%s.%s.%04d.json", spec.prefix, kind, spec.index)
	for i := range result.Findings {
		result.Findings[i].ID = fmt.Sprintf("%s-%s%04d-%d", kind, spec.findingPrefix, spec.index, i)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	defer clear(raw)
	if err = v.Put(name, raw); err != nil {
		return err
	}
	if b.receipts == nil {
		b.receipts = make(map[string]nativeReceipt)
	}
	b.receipts[kind] = nativeReceipt{name, fmt.Sprintf("%x", sha256.Sum256(raw))}
	return nil
}

// Merge verified results in plan order, regardless of completion order.
func (b nativeBatch) readResult(v *vault.Vault, kind string) (engines.CapturedResult, nativeReceipt, error) {
	var out engines.CapturedResult
	receipt := b.receipts[kind]
	if receipt.name == "" {
		return out, receipt, nil
	}
	raw, err := v.ReadVerified(receipt.name)
	if err != nil {
		return out, receipt, err
	}
	defer clear(raw)
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != receipt.digest || json.Unmarshal(raw, &out) != nil || out.Kind != kind {
		return out, receipt, errors.New("invalid native engine receipt")
	}
	return out, receipt, nil
}

// Share the scheduler across text, DEX, ordinary APK and large APK inputs.
// A slow archive does not hold a barrier after every ten groups.
func runNativeFileQueue(ctx context.Context, c Config, v *vault.Vault, plans []nativePlan, notify func(scheduler.Decision), progress func(int)) ([]nativeBatch, error) {
	all := make([]nativeBatch, len(plans))
	offset := 0
	if progress != nil {
		progress(0)
	}
	for start := 0; start < len(plans) && ctx.Err() == nil; start += nativeWindow {
		window := plans[start:min(len(plans), start+nativeWindow)]
		for _, p := range window {
			if p.output == nil {
				return nil, errors.New("missing native output plan")
			}
		}
		batches, err := runNativeWindow(ctx, c, v, window, notify, func(n int) {
			if progress != nil {
				progress(offset + n)
			}
		})
		if err != nil {
			return nil, err
		}
		done := 0
		for i, b := range batches {
			// Records have been sealed. Only keep the per-engine status and receipt.
			b.Trace = scheduler.Trace{}
			all[start+i] = b
			complete := len(b.Scheduling) > 0
			for _, job := range b.Scheduling {
				complete = complete && job.Status == "COMPLETED"
			}
			if complete {
				done += max(1, len(window[i].names))
			}
		}
		offset += done
	}
	return all, nil
}

func scheduleNative(ctx context.Context, c Config, v *vault.Vault, artifacts map[string][]byte, notify func(scheduler.Decision)) (nativeBatch, error) {
	plan := nativePlan{record: "native.scheduling.json", direct: artifacts}
	for _, data := range artifacts {
		plan.size += int64(len(data))
	}
	batches, err := runNativeWindow(ctx, c, v, []nativePlan{plan}, notify, nil)
	if err != nil {
		return nativeBatch{}, err
	}
	return batches[0], nil
}

func (p nativePlan) memory(kind string) int {
	size := p.size
	if size > process.MaxMemoryAPKBytes {
		size = 0 // authenticated streaming view
	}
	inputMiB := int((size + (1 << 20) - 1) >> 20)
	memory := 512 + 256 + 16 + 64 + 256
	if kind == "clamav" {
		_, _, scratch := process.ClamAVProfile(p.size, p.file != nil && p.size > 32<<20)
		memory = 2048 + 512 + scratch + 64 + 256
		if p.file != nil && p.size > 32<<20 {
			memory += 3 * (process.NativeBatchBytes >> 20)
		}
	}
	// Account for plaintext, sealed input and the sandbox's read-only copy.
	return memory + 3*inputMiB
}

func (p nativePlan) scan(ctx context.Context, v *vault.Vault, profile process.SandboxConfig, engine engines.CapturedConfig) (engines.CapturedResult, error) {
	if p.source != nil {
		v = p.source
	}
	if f := p.file; f != nil {
		if f.size > process.NativeLargeAPKBytes {
			snapshot, err := openNativeAPK(ctx, v, *f)
			if err != nil {
				return engines.CapturedResult{}, err
			}
			defer snapshot.Close()
			out := engines.ScanWholeAPK(ctx, profile, engine, f.name, snapshot, time.Now().UTC())
			engines.ScanTimedOutAPKMembers(ctx, profile, &out, snapshot, f.size)
			return out, nil
		}
		var data bytes.Buffer
		data.Grow(int(f.size))
		defer func() { clear(data.Bytes()) }()
		if err := copyAPKSignatureSource(ctx, v, *f, &data); err != nil {
			return engines.CapturedResult{}, err
		}
		if f.size > 32<<20 {
			out := engines.ScanCapturedLargeAPK(ctx, profile, engine, f.name, data.Bytes(), time.Now().UTC())
			engines.ScanTimedOutAPKMembers(ctx, profile, &out, bytes.NewReader(data.Bytes()), f.size)
			return out, nil
		}
		return engines.ScanCaptured(ctx, profile, engine, map[string][]byte{f.name: data.Bytes()}, time.Now().UTC()), nil
	}
	inputs := p.direct
	if len(p.names) > 0 {
		inputs = make(map[string][]byte, len(p.names))
		defer func() {
			for _, data := range inputs {
				clear(data)
			}
		}()
		for _, name := range p.names {
			if err := ctx.Err(); err != nil {
				return engines.CapturedResult{}, err
			}
			data, err := v.ReadVerified(name)
			if err != nil {
				return engines.CapturedResult{}, err
			}
			inputs[name] = data
		}
	}
	return engines.ScanCaptured(ctx, profile, engine, inputs, time.Now().UTC()), nil
}

func (b *nativeBatch) store(v *vault.Vault, record string) error {
	raw, err := json.Marshal(struct {
		Schema  int             `json:"schema"`
		Failure string          `json:"failure,omitempty"`
		Trace   scheduler.Trace `json:"trace"`
	}{1, b.Failure, b.Trace})
	if err != nil {
		return err
	}
	if err = v.Put(record, raw); err != nil {
		return err
	}
	b.Stored = true
	return nil
}

// Every engine/input pair owns a slot in the same scheduler. Slow archives
// cannot monopolize a queue by holding reservations for other engines.
func runNativeWindow(ctx context.Context, c Config, v *vault.Vault, plans []nativePlan, notify func(scheduler.Decision), progress func(int)) ([]nativeBatch, error) {
	if len(plans) == 0 || len(plans) > nativeWindow {
		return nil, errors.New("invalid native window size")
	}
	batches := make([]nativeBatch, len(plans))
	if c.PythonSandbox == nil || len(c.NativeEngines) == 0 {
		return batches, nil
	}
	policy := scheduler.Policy{}
	if c.Scheduling != nil {
		policy = *c.Scheduling
	}
	parallel := min(scheduler.MaxWorkers, max(1, runtime.GOMAXPROCS(0)*4/5))
	if plans[0].direct != nil {
		parallel = min(2, parallel)
	} else if policy.MemoryMiB == 0 {
		policy.MemoryMiB = scheduler.MaxWorkers * 4096
	}
	failure := ""
	seen := map[string]bool{}
	for _, e := range c.NativeEngines {
		if seen[e.Kind] || e.Kind != "yara" && e.Kind != "yara-x" && e.Kind != "clamav" {
			failure = "Native enrollment contains unsupported or duplicate kinds"
			break
		}
		seen[e.Kind] = true
	}
	runner, err := scheduler.NewAdaptive(ctx, parallel, policy, v.Root)
	if err != nil {
		failure = "Native resource admission unavailable: " + err.Error()
	}
	for i, p := range plans {
		if p.file == nil && (len(p.direct)+len(p.names) == 0 || len(p.direct)+len(p.names) > 128 || p.size > process.NativeBatchBytes) || p.size < 0 {
			failure = "Captured artifact inventory is empty or exceeds native bounds"
		}
		batches[i] = nativeBatch{Results: map[string]engines.CapturedResult{}, Scheduling: map[string]scheduler.Result{}, Trace: scheduler.Trace{Schema: 1, Policy: policy}}
	}
	if failure == "" {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		// Workers cannot observe concurrent mutations to the live vault index.
		inputs := v.ReadOnlySnapshot()
		var writeErr error
		n := len(c.NativeEngines)
		jobs := make([]scheduler.Job, 0, n*len(plans))
		outputs := make([]engines.CapturedResult, n*len(plans))
		slots := make(map[string]int, len(outputs))
		failures := make([]error, len(outputs))
		for i, p := range plans {
			for j, e := range c.NativeEngines {
				slot := i*n + j
				id := fmt.Sprintf("%d/%s", i, e.Kind)
				slots[id] = slot
				priority := 50
				// Start one antivirus job alongside the pattern scanners.
				// Queue further antivirus passes behind the faster checks.
				if e.Kind == "clamav" && i > 0 {
					priority = 40
				}
				jobs = append(jobs, scheduler.Job{ID: id, MemoryMiB: p.memory(e.Kind), DiskMiB: 64, Priority: priority, Run: func(ctx context.Context) error {
					out, err := p.scan(ctx, inputs, *c.PythonSandbox, e)
					if err != nil {
						failures[slot] = err
						return err
					}
					outputs[slot] = out
					if out.Status != "COMPLETED" && out.Status != "PARTIAL" {
						return errors.New("native worker returned " + out.Status)
					}
					return nil
				}})
			}
		}
		finished := make([]int, len(plans))
		completed := 0
		// Keep job decisions even when a long run exhausts the observer trace.
		decisions := make([][]scheduler.Decision, len(plans))
		runner.Notify = func(d scheduler.Decision) {
			if notify != nil {
				notify(d)
			}
			slot, exists := slots[d.Job]
			if !exists {
				return
			}
			i := slot / n
			d.Job = c.NativeEngines[slot%n].Kind
			decisions[i] = append(decisions[i], d)
			if d.Kind != "FINISHED" {
				return
			}
			if spec := plans[i].output; spec != nil && outputs[slot].Status != "" {
				if writeErr == nil {
					writeErr = batches[i].persist(v, *spec, c.NativeEngines[slot%n].Kind, outputs[slot])
					if writeErr != nil {
						cancel()
					} else if sealed := plans[i].sealed; sealed != nil {
						sealed(c.NativeEngines[slot%n].Kind, outputs[slot].Artifacts)
					}
				}
				outputs[slot] = engines.CapturedResult{}
			}
			if progress != nil && d.Reason == "COMPLETED" && writeErr == nil {
				finished[i]++
				if finished[i] == n {
					completed += max(1, len(plans[i].names))
					progress(completed)
				}
			}
		}
		results := runner.Run(ctx, jobs)
		if writeErr != nil {
			return nil, writeErr
		}
		trace := runner.Trace()
		for i := range batches {
			b := &batches[i]
			b.Trace = trace
			b.Trace.Results = nil
			b.Trace.Decisions = nil
			if i == 0 {
				for _, d := range trace.Decisions {
					if d.Job == "" {
						b.Trace.Decisions = append(b.Trace.Decisions, d)
					}
				}
			}
			b.Trace.Decisions = append(b.Trace.Decisions, decisions[i]...)
			if i == 0 {
				sort.SliceStable(b.Trace.Decisions, func(i, j int) bool { return b.Trace.Decisions[i].At.Before(b.Trace.Decisions[j].At) })
			}
			for j, e := range c.NativeEngines {
				slot := i*n + j
				r := results[slot]
				r.ID = e.Kind
				if err := failures[slot]; err != nil {
					switch {
					case errors.Is(err, process.ErrWholeAPKView), errors.Is(err, process.ErrWholeAPKMemory):
						r.Error = "Whole-file view or memory unavailable. Original retained."
					case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
					default:
						return nil, err
					}
				}
				b.Scheduling[e.Kind] = r
				b.Trace.Results = append(b.Trace.Results, r)
				if outputs[slot].Status != "" {
					b.Results[e.Kind] = outputs[slot]
				}
			}
		}
	}
	for i, p := range plans {
		batches[i].Failure = failure
		if err := batches[i].store(v, p.record); err != nil {
			return nil, err
		}
	}
	return batches, nil
}

func (b nativeBatch) missing(kind string) importedScan {
	row := importedScan{Status: "BLOCKED", Reason: b.Failure}
	if job, ok := b.Scheduling[kind]; ok {
		row.Reason = job.Error
		if job.Status == "NOT_RUN" || job.Status == "CANCELLED" {
			row.Status = "NOT_RUN"
		}
	}
	if row.Reason == "" {
		row.Reason = "Sandbox or resource admission did not produce a scanner result"
	}
	return row
}
