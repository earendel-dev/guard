package updates

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// HoldSource prevents activation by any compliant updater while a session uses its pinned source.
// Kernel locks are shared by readers and released on process exit; expired metadata is still rejected by Current.
func HoldSource(ctx context.Context, root string) (func(), error) {
	if !filepath.IsAbs(root) {
		return nil, errors.New("absolute initialized source root required")
	}
	if info, err := os.Lstat(filepath.Join(root, "state.json")); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("source store is not initialized")
	}
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	return lockUsage(ctx, canonical, false)
}

func lockUsage(ctx context.Context, root string, exclusive bool) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path := filepath.Join(root, ".usage")
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return nil, errors.New("unsafe source usage lock")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	good := false
	defer func() {
		if !good {
			file.Close()
		}
	}()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		locked, err := tryUsageLock(file, exclusive)
		if err != nil {
			return nil, err
		}
		if locked {
			good = true
			return func() { file.Close() }, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, errors.New("source is in use; activation deferred")
		case <-ticker.C:
		}
	}
}

// Latest returns signature-verified rollback state even when the active data has expired.
// It must never be used as permission to analyze expired data.
func (s *Store) Latest(ctx context.Context, component string) (Activation, error) {
	unlock, err := s.lock(ctx)
	if err != nil {
		return Activation{}, err
	}
	defer unlock()
	state, err := s.readState()
	if err != nil {
		return Activation{}, err
	}
	active, ok := state.Components[component]
	if !ok {
		return Activation{}, os.ErrNotExist
	}
	active.Metadata = append([]byte(nil), active.Metadata...)
	active.Signature = append([]byte(nil), active.Signature...)
	return active, nil
}
