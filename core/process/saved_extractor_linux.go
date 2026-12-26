//go:build linux && amd64

package process

import (
	"context"
	_ "embed"
	"errors"
	"io"
	"time"
)

//go:embed ios_backup_unlock.py
var iosBackupUnlock []byte

//go:embed disk_image_extract.py
var diskImageExtract []byte

func runImageExtractor(ctx context.Context, c SandboxConfig, python, pythonHash string, runtime PythonRuntime, input *EvidenceArchive, request []byte, output io.Writer) error {
	limits := PythonLimits{
		MemoryMiB:  512,
		CPUSeconds: 120 + int(input.Size()>>21),
		Timeout:    5*time.Minute + input.scanWindow(),
	}
	result := runPythonBytes(ctx, c, python, pythonHash, diskImageExtract, request, limits, &runtime, input, output)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if result.Err != nil {
		return errors.New("the isolated filesystem reader could not finish")
	}
	return nil
}

func runIOSBackupUnlock(ctx context.Context, c SandboxConfig, python, pythonHash string, runtime PythonRuntime, input *EvidenceArchive, request []byte, output io.Writer) error {
	limits := PythonLimits{
		MemoryMiB:  512,
		CPUSeconds: 120 + int(input.Size()>>21),
		Timeout:    3*time.Minute + input.scanWindow() + time.Duration(input.treeFiles)*time.Second/8,
	}
	result := runPythonBytes(ctx, c, python, pythonHash, iosBackupUnlock, request, limits, &runtime, input, output)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if result.Err != nil {
		return errors.New("the backup could not be unlocked or read in the isolated environment")
	}
	return nil
}
