//go:build linux

package process

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestBinaryStreamContinuesWithProgressAndStopsWhenIdle(t *testing.T) {
	var output bytes.Buffer
	active := RunBinaryWhileProgress(t.Context(), "/bin/sh", []string{"-c",
		"for n in 1 2 3 4 5 6 7 8; do printf x; sleep 0.1; done"}, &output, 500*time.Millisecond)
	if active.Err != nil || output.String() != "xxxxxxxx" {
		t.Fatalf("active stream stopped: %q, %v", output.String(), active.Err)
	}
	output.Reset()
	stalled := RunBinaryWhileProgress(t.Context(), "/bin/sh", []string{"-c", "printf y; exec sleep 5"}, &output, 500*time.Millisecond)
	if !errors.Is(stalled.Err, ErrBinaryStreamStalled) || output.String() != "y" {
		t.Fatalf("idle stream lost its prefix or missed the stall: %q, %v", output.String(), stalled.Err)
	}
}
