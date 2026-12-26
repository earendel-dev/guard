//go:build linux && amd64

package process

import (
	"context"
	"os"
	"os/exec"
)

// RunMaintenance executes the pinned vendor tool from sealed bytes. This
// separate network-enabled process receives only the maintenance workspace.
func RunMaintenance(ctx context.Context, executable, pin string, args []string, workspace string) Result {
	binary, err := sealedComponent(ctx, executable, pin, 64<<20)
	if err != nil {
		return Result{Err: err}
	}
	defer binary.Close()
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", args...)
	cmd.Args[0] = executable
	cmd.ExtraFiles = []*os.File{binary}
	cmd.Dir = workspace
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "HOME=" + workspace, "TMPDIR=" + workspace}
	return collect(ctx, cmd, nil, 64<<10)
}
