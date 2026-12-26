// Package process executes fixed commands with deadlines and bounded output.
package process

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"sync"
	"time"
)

// Result preserves failure and truncation separately from successful output.
type Result struct {
	Output    []byte
	Stderr    []byte
	Err       error
	Truncated bool
}

// RunBinary preserves stdout and stderr independently for exact file captures.
func RunBinary(ctx context.Context, executable string, args []string) Result {
	return runBinaryLimited(ctx, executable, args, 33<<20)
}

// RunAndroidQFDump supplies a bounded input to the chunked importer.
func RunAndroidQFDump(ctx context.Context, executable string, args []string) Result {
	return runBinaryLimited(ctx, executable, args, AndroidQFDumpLimit)
}

// RunAndroidQFFileList allows repeated per-path diagnostics from a single
// reviewed directory listing. The file payload and deadline stay bounded.
func RunAndroidQFFileList(parent context.Context, executable string, args []string) Result {
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	output := &cappedBuffer{max: 32 << 20}
	result := runBinaryStream(ctx, executable, args, output, 1<<20)
	result.Output = output.data
	result.Truncated = result.Truncated || output.truncated
	return result
}

func runBinaryLimited(ctx context.Context, executable string, args []string, limit int) Result {
	output := &cappedBuffer{max: limit}
	result := RunBinaryTo(ctx, executable, args, output, 90*time.Second)
	result.Output = output.data
	result.Truncated = result.Truncated || output.truncated
	return result
}

// RunBinaryTo streams stdout to the caller and keeps bounded stderr separate.
func RunBinaryTo(ctx context.Context, executable string, args []string, output io.Writer, timeout time.Duration) Result {
	if output == nil || timeout <= 0 {
		return Result{Err: errors.New("invalid binary stream destination or deadline")}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return runBinaryStream(ctx, executable, args, output, 64<<10)
}

var ErrBinaryStreamStalled = errors.New("binary stream stopped delivering bytes")

// RunBinaryWhileProgress allows long transfers while the destination
// continues to receive bytes. Stderr activity alone cannot extend a transfer.
func RunBinaryWhileProgress(parent context.Context, executable string, args []string, output io.Writer, idle time.Duration) Result {
	if output == nil || idle <= 0 {
		return Result{Err: errors.New("invalid binary stream destination or inactivity timeout")}
	}
	progress := make(chan struct{}, 1)
	ctx, cancel := withProgressTimeout(parent, idle, progress, ErrBinaryStreamStalled)
	defer cancel(nil)
	return runBinaryStream(ctx, executable, args, streamProgress{output, progress}, 64<<10)
}

func withProgressTimeout(parent context.Context, idle time.Duration, progress <-chan struct{}, stalled error) (context.Context, context.CancelCauseFunc) {
	ctx, cancel := context.WithCancelCause(parent)
	go func() {
		timer := time.NewTimer(idle)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-progress:
				timer.Reset(idle)
			case <-timer.C:
				select {
				case <-progress:
					timer.Reset(idle)
				default:
					cancel(stalled)
					return
				}
			}
		}
	}()
	return ctx, cancel
}

type streamProgress struct {
	out      io.Writer
	progress chan<- struct{}
}

func (w streamProgress) Write(p []byte) (int, error) {
	n, err := w.out.Write(p)
	if n > 0 {
		select {
		case w.progress <- struct{}{}:
		default:
		}
	}
	return n, err
}

func runBinaryStream(ctx context.Context, executable string, args []string, output io.Writer, diagnosticLimit int) Result {
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.WaitDelay = 2 * time.Second
	diagnostics := &cappedBuffer{max: diagnosticLimit}
	cmd.Stdout, cmd.Stderr = output, diagnostics
	err := cmd.Run()
	if cause := context.Cause(ctx); cause != nil {
		err = cause
	}
	return Result{Stderr: diagnostics.data, Err: err, Truncated: diagnostics.truncated}
}

type cappedBuffer struct {
	mu        sync.Mutex
	data      []byte
	max       int
	truncated bool
}

// Write drains excess output without allocating beyond the configured ceiling.
func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	remaining := b.max - len(b.data)
	if n > remaining {
		b.data = append(b.data, p[:remaining]...)
		b.truncated = true
	} else {
		b.data = append(b.data, p...)
	}
	return n, nil
}

// Run never invokes an intermediary shell and always applies a timeout.
func Run(ctx context.Context, executable string, args []string, input []byte, limit int, timeout time.Duration) Result {
	return run(ctx, executable, args, input, limit, timeout, false)
}

// RunWithoutNetwork fails closed unless the OS can create an isolated network namespace.
func RunWithoutNetwork(ctx context.Context, executable string, args []string, input []byte, limit int, timeout time.Duration) Result {
	return run(ctx, executable, args, input, limit, timeout, true)
}

// run centralizes output/deadline handling for ordinary and network-isolated children.
func run(ctx context.Context, executable string, args []string, input []byte, limit int, timeout time.Duration, withoutNetwork bool) Result {
	if limit <= 0 || limit > 32<<20 || timeout <= 0 || timeout > 10*time.Minute {
		return Result{Err: errors.New("invalid process resource limits")}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, args...)
	if withoutNetwork {
		if e := disableNetwork(cmd); e != nil {
			return Result{Err: e}
		}
	}
	return collect(ctx, cmd, input, limit)
}

// collect bounds both output streams and preserves cancellation for every launch profile.
func collect(ctx context.Context, cmd *exec.Cmd, input []byte, limit int) Result {
	b := &cappedBuffer{max: limit}
	return collectOutput(ctx, cmd, input, b, b)
}

func collectOutput(ctx context.Context, cmd *exec.Cmd, input []byte, b *cappedBuffer, writer io.Writer) Result {
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdout = writer
	cmd.Stderr = writer
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	err := cmd.Run()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return Result{Output: b.data, Err: err, Truncated: b.truncated}
}
