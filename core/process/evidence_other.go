//go:build !linux || !amd64

package process

import (
	"context"
	"errors"
	"io"
)

var ErrWholeAPKMemory = errors.New("whole APK snapshot admission requires Linux amd64")

func admitWholeAPKSnapshot(_ int64) error { return ErrWholeAPKMemory }

func mountAPKFile(_ context.Context, _ int64, _ io.ReaderAt, _ func()) (*apkFileView, error) {
	return nil, ErrWholeAPKView
}

func newEvidenceArchive(ctx context.Context, build func(io.Writer) error, maximum int64) (*EvidenceArchive, error) {
	return nil, errors.New("anonymous sealed acquisition snapshots require Linux amd64")
}
func runPythonEvidenceSandbox(ctx context.Context, c SandboxConfig, python, pythonSHA256, script, hash string, input []byte, limits PythonLimits, dependency PythonRuntime, evidence *EvidenceArchive) Result {
	return Result{Err: errors.New("acquisition sandbox requires Linux amd64")}
}

func mountEvidenceTree(_ context.Context, _ []EvidenceTreeFile, _ func(int, []byte, int64) (int, error), _ func()) (*apkFileView, error) {
	return nil, errors.New("read-only saved file view requires Linux amd64")
}
