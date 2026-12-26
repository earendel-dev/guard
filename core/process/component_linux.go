//go:build linux && amd64

package process

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/earendel-dev/guard/core/integrity"
	"golang.org/x/sys/unix"
)

// sealedComponent copies through a descriptor-checked, cancellable reader and only
// publishes the immutable anonymous snapshot after complete provenance validation.
func sealedComponent(ctx context.Context, path, expected string, limit int64) (*os.File, error) {
	if limit > 256<<20 {
		limit = 256 << 20
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("absolute component path required")
	}
	fd, err := unix.MemfdCreate("guard-component", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	snapshot := os.NewFile(uintptr(fd), "component")
	if _, err = integrity.CopyVerified(ctx, path, expected, limit, snapshot); err != nil {
		snapshot.Close()
		return nil, err
	}
	if _, err = snapshot.Seek(0, 0); err != nil {
		snapshot.Close()
		return nil, err
	}
	if _, err = unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		snapshot.Close()
		return nil, err
	}
	return snapshot, nil
}
