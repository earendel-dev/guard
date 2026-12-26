//go:build !windows

package vault

import "github.com/earendel-dev/guard/core/integrity"

// restrictDirectory prevents group and other users from traversing private storage.
func restrictDirectory(path string) error { return integrity.RestrictDirectory(path) }
