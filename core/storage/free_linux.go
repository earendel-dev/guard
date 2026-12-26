package storage

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// AvailableBytes reports the free space accessible to the current user. A WSL
// launcher may name the Windows mount holding the distro's root virtual disk.
func AvailableBytes(path string) (uint64, error) {
	directory, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer directory.Close()
	var volume unix.Statfs_t
	if err := unix.Fstatfs(int(directory.Fd()), &volume); err != nil {
		return 0, err
	}
	available, err := freeOnVolume(volume)
	backing, configured := os.LookupEnv("GUARD_WSL_BACKING_MOUNT")
	if err != nil || !configured {
		return available, err
	}
	var root unix.Statfs_t
	if err := unix.Statfs("/", &root); err != nil {
		return 0, err
	}
	if root.Type != volume.Type || root.Fsid != volume.Fsid {
		return available, nil
	}
	if !filepath.IsAbs(backing) || filepath.Clean(backing) == "/" {
		return 0, errors.New("WSL backing storage location is invalid")
	}
	var windows unix.Statfs_t
	if err := unix.Statfs(backing, &windows); err != nil {
		return 0, errors.Join(errors.New("could not query the Windows volume backing WSL storage"), err)
	}
	if windows.Type == root.Type && windows.Fsid == root.Fsid {
		return 0, errors.New("configured WSL backing mount did not resolve to a separate volume")
	}
	physicalFree, err := freeOnVolume(windows)
	return min(available, physicalFree), err
}

func freeOnVolume(volume unix.Statfs_t) (uint64, error) {
	if volume.Bsize <= 0 || volume.Bavail > ^uint64(0)/uint64(volume.Bsize) {
		return 0, errors.New("storage capacity could not be verified")
	}
	return volume.Bavail * uint64(volume.Bsize), nil
}
