//go:build linux && amd64

package process

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/earendel-dev/guard/core/integrity"
	"golang.org/x/sys/unix"
)

var ErrWholeAPKMemory = errors.New("insufficient memory available for the sealed whole-APK snapshot")

func admitWholeAPKSnapshot(size int64) error {
	meminfo, err := integrity.ReadFileBounded("/proc/meminfo", 64<<10)
	if err != nil {
		return errors.Join(ErrWholeAPKMemory, err)
	}
	for line := range strings.SplitSeq(string(meminfo), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "MemAvailable:" && fields[2] == "kB" {
			available, err := strconv.ParseInt(fields[1], 10, 64)
			if err == nil && available >= (2*size+(512<<20))>>10 {
				return nil
			}
			break
		}
	}
	return ErrWholeAPKMemory
}

type archiveWriter struct {
	ctx       context.Context
	writer    io.Writer
	remaining int64
}

func (w *archiveWriter) Write(data []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(data)) > w.remaining {
		return 0, errors.New("complete evidence input exceeds its snapshot profile; nothing sampled")
	}
	n, err := w.writer.Write(data)
	w.remaining -= int64(n)
	return n, err
}

func newEvidenceArchive(ctx context.Context, build func(io.Writer) error, maximum int64) (*EvidenceArchive, error) {
	if build == nil {
		return nil, os.ErrInvalid
	}
	fd, err := unix.MemfdCreate("guard-input", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "evidence")
	good := false
	defer func() {
		if !good {
			file.Close()
		}
	}()
	hash := sha256.New()
	writer := &archiveWriter{ctx: ctx, writer: io.MultiWriter(file, hash), remaining: maximum}
	if err = build(writer); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	size, err := file.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, err
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if _, err = unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		return nil, err
	}
	good = true
	return &EvidenceArchive{file: file, digest: hex.EncodeToString(hash.Sum(nil)), size: size}, nil
}

func runPythonEvidenceSandbox(ctx context.Context, c SandboxConfig, python, pythonSHA256, script, hash string, input []byte, limits PythonLimits, dependency PythonRuntime, evidence *EvidenceArchive) Result {
	return runPythonProfile(ctx, c, python, pythonSHA256, script, hash, input, limits, &dependency, evidence)
}

func mountEvidence(evidence *EvidenceArchive, target string, args *[]string, files *[]*os.File) error {
	if evidence.view != nil {
		*args = append(*args, "--ro-bind", evidence.view.path, target)
		return nil
	}
	// Concurrent scanners each consume a whole file via --ro-bind-data.
	// Reopening the sealed memfd gives each child an independent offset.
	reader, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", evidence.file.Fd()))
	if err != nil {
		return err
	}
	*files = append(*files, reader)
	*args = append(*args, "--ro-bind-data", fmt.Sprint(len(*files)+2), target)
	return nil
}

func checkEvidenceRead(evidence *EvidenceArchive, result Result) Result {
	if evidence != nil && evidence.view != nil {
		if err := evidence.view.err(); err != nil {
			result.Err = err
		}
	}
	return result
}
