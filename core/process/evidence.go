package process

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"time"
)

// EvidenceArchive is an anonymous immutable snapshot. No source host directory is exposed.
type EvidenceArchive struct {
	file      *os.File
	view      *apkFileView
	digest    string
	size      int64
	wholeAPK  bool
	tree      bool
	treeFiles int
}

const MaxMemoryAPKBytes = 256 << 20
const maxEvidenceArchiveBytes = 160 << 20

func (a *EvidenceArchive) Close() error {
	if a.view != nil {
		return a.view.close()
	}
	return a.file.Close()
}
func (a *EvidenceArchive) SHA256() string   { return a.digest }
func (a *EvidenceArchive) Size() int64      { return a.size }
func (a *EvidenceArchive) IsTree() bool     { return a.tree }
func (a *EvidenceArchive) FileBacked() bool { return a.view != nil }

// ReadAt exposes immutable snapshot bytes, never a writable descriptor.
func (a *EvidenceArchive) ReadAt(data []byte, offset int64) (int, error) {
	if a.tree {
		return 0, os.ErrInvalid
	}
	if a.view != nil {
		return a.view.reader.ReadAt(data, offset)
	}
	return a.file.ReadAt(data, offset)
}

// EvidenceTreeFile identifies a regular file in an authenticated saved case.
type EvidenceTreeFile struct {
	Path string
	Size int64
}

// NewEvidenceTree exposes only the listed saved files to an isolated analyzer.
// The reader authenticates content before returning bytes. The mount owns release
// on success, and callers must close it before mutating the source inventory.
func NewEvidenceTree(ctx context.Context, files []EvidenceTreeFile, size int64, digest string, read func(int, []byte, int64) (int, error), release func()) (*EvidenceArchive, error) {
	if len(files) == 0 || len(digest) != 64 || size < 0 || read == nil || release == nil {
		return nil, os.ErrInvalid
	}
	var total int64
	for _, file := range files {
		if !fs.ValidPath(file.Path) || file.Path == "." || file.Size < 0 || file.Size > size-total {
			return nil, os.ErrInvalid
		}
		total += file.Size
	}
	if total != size {
		return nil, os.ErrInvalid
	}
	view, err := mountEvidenceTree(ctx, files, read, release)
	if err != nil {
		return nil, err
	}
	return &EvidenceArchive{view: view, size: size, digest: digest, tree: true, treeFiles: len(files)}, nil
}

type apkFileView struct {
	path   string
	reader io.ReaderAt
	err    func() error
	close  func() error
}

// ErrWholeAPKView identifies a host that could not expose an authenticated
// virtual file to a sandbox. The preserved case can be scanned elsewhere.
var ErrWholeAPKView = errors.New("authenticated read-only APK view unavailable")

// NewWholeAPKFile exposes one original's authenticated bytes as a seekable
// file without creating a decrypted disk file. It takes ownership of release
// on success. The reader must authenticate each chunk before returning bytes.
func NewWholeAPKFile(ctx context.Context, size int64, digest string, reader io.ReaderAt, release func()) (*EvidenceArchive, error) {
	if size <= NativeLargeAPKBytes || len(digest) != 64 || reader == nil || release == nil {
		return nil, os.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	view, err := mountAPKFile(ctx, size, reader, release)
	if err != nil {
		return nil, err
	}
	return &EvidenceArchive{view: view, size: size, digest: digest, wholeAPK: true}, nil
}

// NewEvidenceArchive bounds the complete constructed snapshot; builders must retain every input.
func NewEvidenceArchive(ctx context.Context, build func(io.Writer) error) (*EvidenceArchive, error) {
	return newEvidenceArchive(ctx, build, maxEvidenceArchiveBytes)
}

// NewWholeAPKSnapshot seals one authenticated APK before a verifier can open it.
func NewWholeAPKSnapshot(ctx context.Context, size int64, build func(io.Writer) error) (*EvidenceArchive, error) {
	if size <= NativeLargeAPKBytes || size > MaxMemoryAPKBytes {
		return nil, os.ErrInvalid
	}
	if err := admitWholeAPKSnapshot(size); err != nil {
		return nil, err
	}
	snapshot, err := newEvidenceArchive(ctx, build, size)
	if err != nil {
		return nil, err
	}
	if snapshot.Size() != size {
		snapshot.Close()
		return nil, os.ErrInvalid
	}
	snapshot.wholeAPK = true
	return snapshot, nil
}

func (a *EvidenceArchive) WholeAPK() bool { return a.wholeAPK }

// Scale the wall allowance with sequential work. CPU and address-space
// controls stay independent of disk waiting and the caller can always cancel.
func (a *EvidenceArchive) scanWindow() time.Duration {
	seconds := min(60+int64(a.size>>20)*2, int64((1<<63-1)/time.Second))
	return time.Duration(seconds) * time.Second
}

// RunPythonEvidenceSandbox adds only the sealed current-input archive to the optional plugin profile.
func RunPythonEvidenceSandbox(ctx context.Context, c SandboxConfig, python, pythonSHA256, script, hash string, input []byte, limits PythonLimits, dependency PythonRuntime, evidence *EvidenceArchive) Result {
	if evidence == nil {
		return Result{Err: os.ErrInvalid}
	}
	if err := validPythonLimits(input, limits); err != nil {
		return Result{Err: err}
	}
	if evidence.WholeAPK() {
		limits.CPUSeconds = max(limits.CPUSeconds, 30+int(evidence.Size()>>23))
		limits.Timeout = evidence.scanWindow()
	}
	return runPythonEvidenceSandbox(ctx, c, python, pythonSHA256, script, hash, input, limits, dependency, evidence)
}

// RunPythonExtendedEvidenceSandbox retains larger passive scanner outputs.
// Other sandbox resources and isolation stay on the normal evidence profile.
func RunPythonExtendedEvidenceSandbox(ctx context.Context, c SandboxConfig, python, pythonSHA256, script, hash string, input []byte, limits PythonLimits, dependency PythonRuntime, evidence *EvidenceArchive) Result {
	if evidence == nil {
		return Result{Err: os.ErrInvalid}
	}
	if err := validPythonOutputLimits(input, limits, 24<<20); err != nil {
		return Result{Err: err}
	}
	if evidence.IsTree() {
		// File data is supplied lazily. Reserve time for account and manifest
		// traversals without tying memory to the total backup size.
		limits.CPUSeconds = 60 + evidence.treeFiles/32
		limits.Timeout = 3*time.Minute + time.Duration(evidence.treeFiles)*time.Second/8
	}
	return runPythonEvidenceSandbox(ctx, c, python, pythonSHA256, script, hash, input, limits, dependency, evidence)
}
