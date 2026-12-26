//go:build !linux || !amd64

package process

import (
	"context"
	"errors"

	"github.com/earendel-dev/guard/core/policy"
)

func captureAndroidQFModule(context.Context, SandboxConfig, string, string, string, AndroidQFModule, []androidQFRead, func(context.Context, policy.Operation) Result, *AndroidQFCoverage) (string, func(), error) {
	return "", nil, errors.New("AndroidQF sandbox unavailable")
}
