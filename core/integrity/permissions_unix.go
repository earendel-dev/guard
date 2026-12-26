//go:build !windows && !linux

package integrity

import "os"

// RestrictDirectory limits owner-private state to its operating-system account.
func RestrictDirectory(path string) error { return os.Chmod(path, 0700) }

func RestrictFile(path string) error { return os.Chmod(path, 0600) }
