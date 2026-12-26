package configuration

import (
	"context"
	"errors"
	"github.com/earendel-dev/guard/core/integrity"
	"os"
	"path/filepath"
	"time"
)

// TryMaintenanceLock serializes updates sharing a private workspace without
// holding the active configuration lease during downloads.
func TryMaintenanceLock(path string) (func(), error) {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return nil, errors.New("unsafe maintenance lock")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	locked, err := tryConfigLock(file)
	if err != nil || !locked {
		file.Close()
		return nil, errors.Join(errors.New("maintenance already active or unavailable"), err)
	}
	return func() { file.Close() }, nil
}

// Hold pins the owner configuration across processes for the lifetime of an active case.
func Hold(ctx context.Context, path, expected string) (func(), error) {
	if path == "" {
		return func() {}, nil
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	path = filepath.Join(parent, filepath.Base(path))
	lockPath := path + ".lock"
	if info, err := os.Lstat(lockPath); err == nil && !info.Mode().IsRegular() {
		return nil, errors.New("unsafe configuration usage lock")
	}
	file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	good := false
	defer func() {
		if !good {
			file.Close()
		}
	}()
	if err = integrity.RestrictFile(lockPath); err != nil {
		return nil, err
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		locked, err := tryConfigSharedLock(file)
		if err != nil {
			return nil, err
		}
		if locked {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			return nil, errors.New("configuration busy")
		case <-ticker.C:
		}
	}
	actual, err := integrity.Digest(path)
	if err != nil {
		return nil, err
	}
	if actual != expected || expected == "" {
		return nil, ErrConflict
	}
	good = true
	return func() { file.Close() }, nil
}
