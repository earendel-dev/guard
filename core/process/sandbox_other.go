//go:build !linux || !amd64

package process

import (
	"context"
	"errors"
)

// runPythonSandbox refuses unsupported profiles rather than weakening their restrictions.
func runPythonSandbox(ctx context.Context, c SandboxConfig, python, pythonSHA256, script, scriptSHA256 string, input []byte, limits PythonLimits) Result {
	return Result{Err: errors.New("Python OS sandbox currently requires Linux amd64")}
}

func runPythonPluginSandbox(ctx context.Context, c SandboxConfig, python, pythonSHA256, script, scriptSHA256 string, input []byte, limits PythonLimits, dependency PythonRuntime) Result {
	return Result{Err: errors.New("Python plugin OS sandbox currently requires Linux amd64")}
}
