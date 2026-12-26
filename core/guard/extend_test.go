package guard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/integrity"
)

func TestAdditionalPinsRetainPriorIdentityAndFirstViolation(t *testing.T) {
	root := t.TempDir()
	first, second := filepath.Join(root, "first"), filepath.Join(root, "accepted-data")
	if err := os.WriteFile(first, []byte("reviewed runtime"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("accepted payload"), 0600); err != nil {
		t.Fatal(err)
	}
	a, _ := integrity.Digest(first)
	b, _ := integrity.Digest(second)
	m, err := New(map[string]string{first: a})
	if err != nil {
		t.Fatal(err)
	}
	started := m.Snapshot().Started
	if err = m.AddContext(context.Background(), map[string]string{second: b}); err != nil {
		t.Fatal(err)
	}
	if got := m.Snapshot(); len(got.Observations) != 2 || !got.Started.Equal(started) || got.Attempts != 2 {
		t.Fatal("late data reset monitor", got)
	}
	if err = os.Rename(first, first+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(first, []byte("reviewed runtime"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = m.AddContext(context.Background(), map[string]string{second: b}); !errors.Is(err, ErrUntrusted) {
		t.Fatal("late data reset earlier identity", err)
	}
	violation := m.Snapshot().FirstViolation
	if violation == nil || violation.Kind != "FILE_IDENTITY_CHANGED" || violation.Path != first {
		t.Fatal(violation)
	}
	if err = m.AddContext(context.Background(), map[string]string{second: strings.Repeat("0", 64)}); !errors.Is(err, ErrUntrusted) || *m.Snapshot().FirstViolation != *violation {
		t.Fatal("first violation replaced", err)
	}
}

func TestAdditionalPinsCannotReplaceReviewedHashOrBypassCancellation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime")
	os.WriteFile(path, []byte("reviewed"), 0600)
	hash, _ := integrity.Digest(path)
	m, err := New(map[string]string{path: hash})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err = m.AddContext(ctx, map[string]string{path: strings.Repeat("0", 64)}); !errors.Is(err, context.Canceled) || m.Snapshot().FirstViolation != nil {
		t.Fatal("cancellation treated as tampering", err)
	}
	if err = m.AddContext(context.Background(), map[string]string{path: strings.Repeat("0", 64)}); !errors.Is(err, ErrUntrusted) || m.Snapshot().FirstViolation.Kind != "PIN_CONFLICT" {
		t.Fatal("pin replacement accepted", err)
	}
	if _, err = NewContext(ctx, map[string]string{path: hash}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled baseline read files", err)
	}
}
