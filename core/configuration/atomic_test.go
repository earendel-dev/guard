package configuration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestSavePreservesPreviousAndRejectsStaleWriter(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "config.json")
	first := []byte(`{"setting":"owner"}`)
	hash, err := Save(ctx, path, first, "")
	if err != nil {
		t.Fatal(err)
	}
	next, err := Save(ctx, path, []byte(`{"setting":"approved"}`), hash)
	if err != nil || next == hash {
		t.Fatal(next, err)
	}
	backup, err := os.ReadFile(filepath.Join(filepath.Dir(path), ".guard-config-"+hash+".json"))
	if err != nil || string(backup) != string(first) {
		t.Fatal("previous owner settings lost", err)
	}
	if _, err = Save(ctx, path, first, hash); !errors.Is(err, ErrConflict) {
		t.Fatal("stale writer replaced settings", err)
	}
	if _, err = Save(ctx, path, first, ""); !errors.Is(err, ErrConflict) {
		t.Fatal("create-only replaced settings", err)
	}
}

func TestSaveCleansOnlyItsOwnPendingFiles(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	older := filepath.Join(dir, ".guard-config-backup-pending-123")
	if err := os.WriteFile(older, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	first := []byte(`{"setting":"owner"}`)
	hash, err := Save(ctx, path, first, "")
	if err != nil {
		t.Fatal(err)
	}
	// Reusing the same digest exercises both creation and an existing backup.
	for range 2 {
		if _, err := Save(ctx, path, first, hash); err != nil {
			t.Fatal(err)
		}
	}
	backup := filepath.Join(dir, ".guard-config-"+hash+".json")
	for file, want := range map[string]string{path: string(first), backup: string(first), older: "preserve"} {
		if data, err := os.ReadFile(file); err != nil || string(data) != want {
			t.Fatalf("unexpected contents of %s: %v", file, err)
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		switch filepath.Join(dir, file.Name()) {
		case path, path + ".lock", backup, older:
		default:
			t.Errorf("unexpected file after save: %s", file.Name())
		}
	}
}

func TestConcurrentWritersAndActiveCaseLease(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "config.json")
	hash, err := Save(ctx, path, []byte(`{"generation":1}`), "")
	if err != nil {
		t.Fatal(err)
	}
	release, err := Hold(ctx, path, hash)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Hold(ctx, path, hash)
	if err != nil {
		release()
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	_, err = Save(short, path, []byte(`{"generation":2}`), hash)
	cancel()
	second()
	release()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("active case allowed configuration mutation", err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := Save(ctx, path, []byte(`{"generation":2}`), hash); results <- e }()
	}
	wg.Wait()
	close(results)
	successes, conflicts := 0, 0
	for e := range results {
		if e == nil {
			successes++
		} else if errors.Is(e, ErrConflict) {
			conflicts++
		} else {
			t.Fatal(e)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatal(successes, conflicts)
	}
	if _, err = Hold(ctx, path, hash); !errors.Is(err, ErrConflict) {
		t.Fatal("stale configuration accepted", err)
	}
}
