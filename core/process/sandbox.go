package process

import (
	"context"
	"errors"
	"time"
)

// SandboxConfig pins OS-installed launch helpers; it does not attest the host kernel.
type SandboxConfig struct {
	BubblewrapSHA256 string `json:"bubblewrap_sha256"`
	PrlimitSHA256    string `json:"prlimit_sha256"`
}

// PythonRuntime pins an optional reviewed dependency archive, not arbitrary host directories.
type PythonRuntime struct {
	Archive string `json:"archive"`
	SHA256  string `json:"sha256"`
}

// RunPythonPluginSandbox extends the same isolation boundary with a sealed dependency archive.
func RunPythonPluginSandbox(ctx context.Context, c SandboxConfig, python, pythonSHA256, script, scriptSHA256 string, input []byte, limits PythonLimits, dependency PythonRuntime) Result {
	if err := validPythonLimits(input, limits); err != nil {
		return Result{Err: err}
	}
	return runPythonPluginSandbox(ctx, c, python, pythonSHA256, script, scriptSHA256, input, limits, dependency)
}

// RunPythonAndroidQFPluginSandbox retains expanded MVT metadata output while
// continuing to use the same isolated plugin runtime and input constraints.
func RunPythonAndroidQFPluginSandbox(ctx context.Context, c SandboxConfig, python, pythonSHA256, script, scriptSHA256 string, input []byte, limits PythonLimits, dependency PythonRuntime) Result {
	if err := validPythonOutputLimits(input, limits, 24<<20); err != nil {
		return Result{Err: err}
	}
	return runPythonPluginSandbox(ctx, c, python, pythonSHA256, script, scriptSHA256, input, limits, dependency)
}

// PythonLimits bounds one single-process analyzer and its private scratch filesystem.
type PythonLimits struct {
	MemoryMiB   int
	CPUSeconds  int
	OutputBytes int
	Timeout     time.Duration
}

// RunPythonSandbox requires the complete Linux isolation profile or returns an error.
// It never falls back to ordinary process execution when setup is denied.
func RunPythonSandbox(ctx context.Context, c SandboxConfig, python, pythonSHA256, script, scriptSHA256 string, input []byte, limits PythonLimits) Result {
	if err := validPythonLimits(input, limits); err != nil {
		return Result{Err: err}
	}
	return runPythonSandbox(ctx, c, python, pythonSHA256, script, scriptSHA256, input, limits)
}

func validPythonLimits(input []byte, limits PythonLimits) error {
	return validPythonOutputLimits(input, limits, 4<<20)
}

func validPythonOutputLimits(input []byte, limits PythonLimits, maxOutput int) error {
	if limits.MemoryMiB < 64 || limits.MemoryMiB > 512 || limits.CPUSeconds < 1 || limits.CPUSeconds > 30 || limits.OutputBytes < 1 || limits.OutputBytes > maxOutput || limits.Timeout <= 0 || limits.Timeout > time.Minute || len(input) > 24<<20 {
		return errors.New("invalid sandbox limits")
	}
	return nil
}
