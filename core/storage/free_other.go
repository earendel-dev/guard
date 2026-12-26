//go:build !linux && !windows

package storage

import "errors"

func AvailableBytes(string) (uint64, error) {
	return 0, errors.New("storage capacity observation is unsupported on this host")
}
