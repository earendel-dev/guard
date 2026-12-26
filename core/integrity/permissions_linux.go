//go:build linux

package integrity

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Avoid rewriting identical permissions: even a no-op chmod generates IN_ATTRIB
// and changes ctime. Opened-descriptor checks also reject a raced final symlink,
// FIFO or device instead of changing permissions on its target.
func restrictOwnerPermissions(path string, directory bool, mode os.FileMode) error {
	flags := unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if directory {
		flags |= unix.O_DIRECTORY
	}
	file, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if (directory && !info.IsDir()) || (!directory && !info.Mode().IsRegular()) {
		return errors.New("private permission target type rejected")
	}
	const permissionBits = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky
	if info.Mode()&permissionBits != mode {
		if err = file.Chmod(mode); err != nil {
			return err
		}
	}
	final, err := file.Stat()
	if err != nil {
		return err
	}
	selected, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(info, final) || !os.SameFile(final, selected) || selected.Mode()&os.ModeSymlink != 0 || final.Mode()&permissionBits != mode {
		return errors.New("private permission target changed")
	}
	return nil
}

func RestrictDirectory(path string) error { return restrictOwnerPermissions(path, true, 0700) }
func RestrictFile(path string) error      { return restrictOwnerPermissions(path, false, 0600) }
