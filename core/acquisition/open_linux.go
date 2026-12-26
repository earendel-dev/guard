//go:build linux

package acquisition

import (
	"golang.org/x/sys/unix"
	"os"
)

func openSource(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
}
