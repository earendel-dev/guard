//go:build !linux || !amd64

package process

import (
	"context"
	"errors"
)

// runNativeSandbox blocks unsupported platforms instead of executing unrestricted scanners.
func runNativeSandbox(ctx context.Context, profile SandboxConfig, request NativeRequest) Result {
	return Result{Err: errors.New("native file-scanner sandbox requires Linux amd64")}
}
