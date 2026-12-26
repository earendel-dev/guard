//go:build !linux || !amd64

package process

import (
	"context"
	"errors"
)

func RunMaintenance(context.Context, string, string, []string, string) Result {
	return Result{Err: errors.New("vendor maintenance requires Linux amd64")}
}
