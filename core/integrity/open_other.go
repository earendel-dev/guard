//go:build !linux && !windows

package integrity

import (
	"errors"
	"os"
)

func openRegular(string) (*os.File, error) {
	return nil, errors.New("checked component reads currently require Linux or Windows; no fallback")
}
