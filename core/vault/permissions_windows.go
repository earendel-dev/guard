//go:build windows

package vault

import (
	"github.com/earendel-dev/guard/core/integrity"
)

// restrictDirectory replaces inherited permissions with owner and SYSTEM access.
func restrictDirectory(path string) error {
	return integrity.RestrictDirectory(path)
}
