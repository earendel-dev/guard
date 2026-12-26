//go:build !linux && !windows

package vault

import "os"

func publishNoReplace(source, destination, _ string) error {
	return os.Link(source, destination)
}
