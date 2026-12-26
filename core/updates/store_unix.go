//go:build !windows

package updates

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

// tryLock uses an OS lock released automatically when a process exits or crashes.
func tryLock(file *os.File) (bool, error) {
	e := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(e, unix.EWOULDBLOCK) || errors.Is(e, unix.EAGAIN) {
		return false, nil
	}
	return e == nil, e
}

func tryUsageLock(file *os.File, exclusive bool) (bool, error) {
	mode := unix.LOCK_SH
	if exclusive {
		mode = unix.LOCK_EX
	}
	err := unix.Flock(int(file.Fd()), mode|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
		return false, nil
	}
	return err == nil, err
}

// replaceState synchronizes a same-directory rename on supported Unix filesystems.
func replaceState(source, target, root string) error {
	if e := os.Rename(source, target); e != nil {
		return e
	}
	directory, e := os.Open(root)
	if e != nil {
		return e
	}
	defer directory.Close()
	return directory.Sync()
}

func publishBlob(source, target, root string) error {
	if err := os.Link(source, target); err != nil {
		return err
	}
	directory, err := os.Open(root)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
