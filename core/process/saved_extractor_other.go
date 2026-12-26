//go:build !linux || !amd64

package process

import (
	"context"
	"errors"
	"io"
)

func runImageExtractor(ctx context.Context, c SandboxConfig, python, pythonHash string, runtime PythonRuntime, input *EvidenceArchive, request []byte, output io.Writer) error {
	return errors.New("filesystem extraction requires the Linux amd64 analyzer")
}

func runIOSBackupUnlock(ctx context.Context, c SandboxConfig, python, pythonHash string, runtime PythonRuntime, input *EvidenceArchive, request []byte, output io.Writer) error {
	return errors.New("backup unlock requires the Linux amd64 analyzer")
}
