//go:build linux

package process

import (
	"os/exec"
	"syscall"
)

// disableNetwork creates a child network namespace with no configured interfaces.
// Missing kernel permissions cause process startup to fail; no fallback is allowed.
func disableNetwork(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	return nil
}
