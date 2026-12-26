// Package workspace initializes storage-only development workspaces without enrolling tools.
package workspace

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/earendel-dev/guard/core/integrity"
)

// DefaultRoot is stable across builds so rebuilds cannot silently reset stop state.
func DefaultRoot() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil || !filepath.IsAbs(base) {
		return "", errors.New("absolute owner configuration directory required")
	}
	current := filepath.Join(base, "guard", "Development")
	legacy := filepath.Join(base, "PressGuard", "Development")
	currentInfo, currentErr := os.Lstat(current)
	legacyInfo, legacyErr := os.Lstat(legacy)
	for _, err := range []error{currentErr, legacyErr} {
		if err != nil && !os.IsNotExist(err) {
			return "", err
		}
	}
	if currentErr == nil && legacyErr == nil {
		return "", errors.New("both current and legacy workspaces exist; select an explicit workspace without resetting stop state")
	}
	if legacyErr == nil {
		if !legacyInfo.IsDir() || legacyInfo.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("legacy workspace requires an ordinary directory")
		}
		return legacy, nil
	}
	if currentErr == nil && (!currentInfo.IsDir() || currentInfo.Mode()&os.ModeSymlink != 0) {
		return "", errors.New("workspace requires an ordinary directory")
	}
	return current, nil
}

// Init creates only local storage configuration. Existing configuration is never rewritten,
// re-pinned or repaired. A stopped workspace can still be opened for saved-case inspection.
func Init(root string) (string, bool, error) {
	if !filepath.IsAbs(root) {
		return "", false, errors.New("absolute private workspace path required")
	}
	root = filepath.Clean(root)
	if err := ordinaryDirectories(root); err != nil {
		return "", false, err
	}
	path := filepath.Join(root, "config.json")
	if _, err := os.Lstat(path); err == nil {
		raw, err := integrity.ReadFileBounded(path, 1<<20)
		var config map[string]json.RawMessage
		if err != nil || json.Unmarshal(raw, &config) != nil || config == nil {
			return "", false, errors.New("existing workspace configuration is unreadable or invalid; retained unchanged")
		}
		for _, key := range []string{"evidence_root", "key_root"} {
			var value string
			if json.Unmarshal(config[key], &value) != nil || !filepath.IsAbs(value) {
				return "", false, errors.New("existing workspace storage configuration requires operator review")
			}
		}
		return path, false, nil
	} else if !os.IsNotExist(err) {
		return "", false, err
	}
	// Refuse an orphan marker, old evidence or any other contents. In particular,
	// deleting config.json must never turn a stopped workspace into a fresh one.
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", false, err
	}
	if err := ordinaryDirectories(root); err != nil {
		return "", false, err
	}
	dir, err := os.Open(root)
	if err != nil {
		return "", false, err
	}
	_, readErr := dir.Readdirnames(1)
	closeErr := dir.Close()
	if readErr != io.EOF || closeErr != nil {
		return "", false, errors.New("new workspace must be empty; existing contents retained")
	}
	if err := integrity.RestrictDirectory(root); err != nil {
		return "", false, err
	}
	raw, err := json.MarshalIndent(map[string]string{
		"evidence_root": filepath.Join(root, "cases"),
		"key_root":      filepath.Join(root, "keys"),
	}, "", "  ")
	if err != nil {
		return "", false, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", false, err
	}
	// A failed write remains visible and is never automatically replaced on retry.
	err = integrity.RestrictFile(path)
	if err == nil {
		_, err = file.Write(raw)
	}
	return path, true, errors.Join(err, file.Sync(), file.Close())
}

// Check each existing path component, including junctions exposed as symlinks.
// This is owner-local setup, not protection against a concurrently hostile OS.
func ordinaryDirectories(path string) error {
	for {
		info, err := os.Lstat(path)
		if err == nil && (!info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
			return errors.New("workspace requires ordinary directories without links")
		}
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
	}
}
