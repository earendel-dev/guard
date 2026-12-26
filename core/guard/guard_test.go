package guard

import (
	"context"
	"errors"
	"github.com/earendel-dev/guard/core/broker"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestTamperLatch ensures a restored file does not erase a prior integrity violation.
func TestTamperLatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "module")
	os.WriteFile(path, []byte("baseline"), 0600)
	hash, _ := broker.Digest(path)
	m, e := New(map[string]string{path: hash})
	if e != nil {
		t.Fatal(e)
	}
	os.WriteFile(path, []byte("changed"), 0600)
	if e = m.Check(); e == nil {
		t.Fatal("change missed")
	}
	os.WriteFile(path, []byte("baseline"), 0600)
	if e = m.Check(); e == nil {
		t.Fatal("violation forgotten")
	}
}

func TestReplacementWithIdenticalBytesAndSnapshotMutationRemainUntrusted(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "component")
	replacement := filepath.Join(root, "replacement")
	for _, name := range []string{path, replacement} {
		if err := os.WriteFile(name, []byte("same original bytes"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	hash, _ := broker.Digest(path)
	monitor, err := New(map[string]string{path: hash})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	if err := monitor.Check(); !errors.Is(err, ErrUntrusted) {
		t.Fatal("same-byte file replacement missed", err)
	}
	snapshot := monitor.Snapshot()
	if snapshot.FirstViolation == nil || snapshot.FirstViolation.Kind != "FILE_IDENTITY_CHANGED" {
		t.Fatal(snapshot)
	}
	snapshot.FirstViolation.Kind = "FORGED"
	snapshot.Observations[0].ExpectedSHA256 = "FORGED"
	if monitor.Snapshot().FirstViolation.Kind != "FILE_IDENTITY_CHANGED" || monitor.Snapshot().Observations[0].ExpectedSHA256 != hash {
		t.Fatal("caller mutated guard evidence")
	}
}

func TestDeletedFilesAndClockDiscontinuitiesLatch(t *testing.T) {
	for _, kind := range []string{"delete", "forward", "backward"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "component")
			if err := os.WriteFile(path, []byte("baseline"), 0600); err != nil {
				t.Fatal(err)
			}
			hash, _ := broker.Digest(path)
			monitor, err := New(map[string]string{path: hash})
			if err != nil {
				t.Fatal(err)
			}
			if kind == "delete" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			} else if kind == "forward" {
				monitor.wall = monitor.wall.Add(-time.Minute)
			} else {
				monitor.wall = monitor.wall.Add(time.Minute)
			}
			if err := monitor.Check(); !errors.Is(err, ErrUntrusted) {
				t.Fatal("failure not latched", err)
			}
			if monitor.Snapshot().FirstViolation == nil {
				t.Fatal("failure evidence missing")
			}
		})
	}
}

func TestCancellationDoesNotBecomeTamperingAndEmptyBaselinesFail(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("empty baseline claimed verification")
	}
	path := filepath.Join(t.TempDir(), "component")
	os.WriteFile(path, []byte("baseline"), 0600)
	hash, _ := broker.Digest(path)
	monitor, err := New(map[string]string{path: hash})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := monitor.CheckContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if monitor.Snapshot().FirstViolation != nil || monitor.Check() != nil {
		t.Fatal("owner cancellation latched as compromise")
	}
}

func TestSameBytesWithChangedMetadataRequiresReview(t *testing.T) {
	path := filepath.Join(t.TempDir(), "component")
	if err := os.WriteFile(path, []byte("stable bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	hash, _ := broker.Digest(path)
	monitor, err := New(map[string]string{path: hash})
	if err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Minute)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(monitor.Check(), ErrUntrusted) || monitor.Snapshot().FirstViolation.Kind != "METADATA_CHANGED" {
		t.Fatal("permission/time metadata drift ignored")
	}
}
