// Package configuration persists explicit owner decisions without resetting unrelated settings.
package configuration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
)

var ErrConflict = errors.New("configuration changed; reload and review before saving")

// Save requires the previous exact digest and retains a content-addressed private backup.
// An empty expected digest means create-only. Every mutation is serialized across processes.
func Save(ctx context.Context, path string, data []byte, expected string) (string, error) {
	if !filepath.IsAbs(path) || len(data) > 1<<20 || len(data) == 0 {
		return "", errors.New("invalid private configuration path or size")
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	path = filepath.Join(parent, filepath.Base(path))
	lockPath := path + ".lock"
	if info, err := os.Lstat(lockPath); err == nil && !info.Mode().IsRegular() {
		return "", errors.New("unsafe configuration lock")
	}
	file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return "", err
	}
	defer file.Close()
	if err = integrity.RestrictFile(lockPath); err != nil {
		return "", err
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		locked, e := tryConfigLock(file)
		if e != nil {
			return "", e
		}
		if locked {
			break
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-timer.C:
			return "", errors.New("configuration busy")
		case <-ticker.C:
		}
	}
	if err = ctx.Err(); err != nil {
		return "", err
	}
	if info, e := os.Lstat(path); e == nil {
		if !info.Mode().IsRegular() || expected == "" {
			return "", ErrConflict
		}
		old, e := integrity.ReadFileBounded(path, 1<<20)
		if e != nil {
			return "", e
		}
		sum := sha256.Sum256(old)
		if hex.EncodeToString(sum[:]) != expected {
			return "", ErrConflict
		}
		backup := filepath.Join(parent, ".guard-config-"+expected+".json")
		out, e := os.CreateTemp(parent, ".guard-config-backup-pending-")
		if e == nil {
			// Unix publishes a hard link. A duplicate digest also leaves
			// the staging name in place on both platforms.
			defer os.Remove(out.Name())
			if e = integrity.RestrictFile(out.Name()); e == nil {
				_, e = out.Write(old)
			}
			if e == nil {
				e = out.Sync()
			}
			closeErr := out.Close()
			if e != nil {
				return "", e
			}
			if closeErr != nil {
				return "", closeErr
			}
			e = publishConfigBackup(out.Name(), backup, parent)
		}
		if e != nil && !os.IsExist(e) {
			return "", e
		} else if hash, e := integrity.Digest(backup); e != nil || hash != expected {
			return "", errors.New("configuration backup integrity failed")
		}
	} else if !os.IsNotExist(e) {
		return "", e
	} else if expected != "" {
		return "", ErrConflict
	}
	pending, err := os.CreateTemp(parent, ".guard-config-pending-")
	if err != nil {
		return "", err
	}
	defer os.Remove(pending.Name())
	if err = integrity.RestrictFile(pending.Name()); err == nil {
		_, err = pending.Write(data)
	}
	if err == nil {
		err = pending.Sync()
	}
	closeErr := pending.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	if err = ctx.Err(); err != nil {
		return "", err
	}
	if err = replaceConfig(pending.Name(), path, parent); err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}
