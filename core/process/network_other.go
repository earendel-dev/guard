//go:build !linux

package process

import (
	"errors"
	"os/exec"
)

// disableNetwork blocks evidence-processing engines where isolation is not implemented.
func disableNetwork(cmd *exec.Cmd) error {
	return errors.New("offline engine requires an enforceable Linux network namespace; no network-enabled fallback")
}
