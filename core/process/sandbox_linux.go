//go:build linux && amd64

package process

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/earendel-dev/guard/core/integrity"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var systemPython = regexp.MustCompile(`^/usr/bin/python(3\.[0-9]{1,2})$`)

// pythonFilter blocks spawning, namespace changes and high-risk kernel interfaces.
// Arch and x32 checks prevent selecting an alternate syscall ABI to evade the deny list.
func pythonFilter() []unix.SockFilter { return workerFilter(false) }

// Only the reviewed Java runtime may create threads. Return ENOSYS on
// clone3 so libc can fall back to clone with inspectable flags.
func workerFilter(threads bool) []unix.SockFilter {
	filters := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.AUDIT_ARCH_X86_64, Jt: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: 0x40000000, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},
	}
	for _, number := range []uint32{unix.SYS_FORK, unix.SYS_VFORK, unix.SYS_CLONE, unix.SYS_CLONE3, unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_PTRACE, unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN, unix.SYS_USERFAULTFD, unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_PIDFD_GETFD, unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY} {
		if threads && number == unix.SYS_CLONE3 {
			filters = append(filters, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: number, Jf: 1}, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)})
			continue
		}
		if threads && number == unix.SYS_CLONE {
			filters = append(filters, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: number, Jf: 4},
				unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16},
				unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: unix.CLONE_THREAD, Jf: 1},
				unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
				unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)})
			continue
		}
		filters = append(filters, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: number, Jf: 1}, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)})
	}
	return append(filters, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW})
}

// sealedFilter passes immutable BPF bytes through a private anonymous descriptor.
func sealedFilter() (*os.File, error) {
	return sealedWorkerFilter(false)
}
func sealedWorkerFilter(threads bool) (*os.File, error) {
	var data bytes.Buffer
	if e := binary.Write(&data, binary.LittleEndian, workerFilter(threads)); e != nil {
		return nil, e
	}
	return sealedBytes("guard-seccomp", data.Bytes())
}

// sealedBytes creates a read-only anonymous snapshot before dropping host filesystem privileges.
func sealedBytes(name string, data []byte) (*os.File, error) {
	fd, e := unix.MemfdCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if e != nil {
		return nil, e
	}
	file := os.NewFile(uintptr(fd), "seccomp")
	if _, e = file.Write(data); e != nil {
		file.Close()
		return nil, e
	}
	if _, e = file.Seek(0, 0); e != nil {
		file.Close()
		return nil, e
	}
	if _, e = unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); e != nil {
		file.Close()
		return nil, e
	}
	return file, nil
}

// runPythonSandbox exposes reviewed runtime files and one script, never host case directories.
func runPythonSandbox(ctx context.Context, c SandboxConfig, python, pythonSHA256, script, scriptSHA256 string, input []byte, limits PythonLimits) Result {
	return runPythonProfile(ctx, c, python, pythonSHA256, script, scriptSHA256, input, limits, nil, nil)
}

func runPythonPluginSandbox(ctx context.Context, c SandboxConfig, python, pythonSHA256, script, scriptSHA256 string, input []byte, limits PythonLimits, dependency PythonRuntime) Result {
	return runPythonProfile(ctx, c, python, pythonSHA256, script, scriptSHA256, input, limits, &dependency, nil)
}

func runPythonProfile(ctx context.Context, c SandboxConfig, python, pythonSHA256, script, scriptSHA256 string, input []byte, limits PythonLimits, dependency *PythonRuntime, evidence *EvidenceArchive) Result {
	if !filepath.IsAbs(script) {
		return Result{Err: errors.New("absolute module path required")}
	}
	info, err := os.Lstat(script)
	if err != nil || !info.Mode().IsRegular() {
		return Result{Err: errors.New("module must be a regular file")}
	}
	scriptBytes, err := integrity.ReadFileBounded(script, 1<<20)
	if err != nil {
		return Result{Err: err}
	}
	scriptDigest := sha256.Sum256(scriptBytes)
	if len(scriptSHA256) != 64 || hex.EncodeToString(scriptDigest[:]) != scriptSHA256 {
		return Result{Err: errors.New("module snapshot integrity mismatch")}
	}
	return runPythonBytes(ctx, c, python, pythonSHA256, scriptBytes, input, limits, dependency, evidence, nil)
}

func runPythonBytes(ctx context.Context, c SandboxConfig, python, pythonSHA256 string, scriptBytes, input []byte, limits PythonLimits, dependency *PythonRuntime, evidence *EvidenceArchive, stdout io.Writer) Result {
	ctx, cancel := context.WithTimeout(ctx, limits.Timeout)
	defer cancel()
	helper, err := integrity.SampleFileLimit(ctx, "/usr/bin/bwrap", 64<<20)
	if err != nil || len(c.BubblewrapSHA256) != 64 || helper.SHA256 != c.BubblewrapSHA256 {
		return Result{Err: errors.New("sandbox helper integrity mismatch")}
	}
	resolved, e := filepath.EvalSymlinks(python)
	if e != nil {
		return Result{Err: e}
	}
	match := systemPython.FindStringSubmatch(resolved)
	if match == nil {
		return Result{Err: errors.New("sandbox requires a distribution /usr/bin/python3.x interpreter")}
	}
	snapshot, e := sealedBytes("guard-module", scriptBytes)
	if e != nil {
		return Result{Err: e}
	}
	defer snapshot.Close()
	stdlib := "/usr/lib/python" + match[1]
	if info, e := os.Lstat(stdlib); e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return Result{Err: errors.New("reviewed Python standard library unavailable")}
	}
	filter, e := sealedFilter()
	if e != nil {
		return Result{Err: e}
	}
	defer filter.Close()
	args := []string{"--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv", "--setenv", "LANG", "C.UTF-8", "--setenv", "TZ", "UTC", "--setenv", "HOME", "/nonexistent", "--ro-bind", stdlib, stdlib, "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64"}
	// Only these runtime libraries are mounted, not the containing host directories.
	libraries := []string{"libc.so.6", "libm.so.6", "libz.so.1", "libexpat.so.1", "libsmartcols.so.1", "libcrypto.so.3", "libssl.so.3", "libffi.so.8", "liblzma.so.5", "libbz2.so.1.0", "libuuid.so.1", "libreadline.so.8", "libtinfo.so.6"}
	if dependency != nil {
		libraries = append(libraries, "libsqlite3.so.0", "libstdc++.so.6", "libgcc_s.so.1", "libpthread.so.0", "libdl.so.2", "librt.so.1")
	}
	for _, name := range libraries {
		path := "/usr/lib/x86_64-linux-gnu/" + name
		source, err := filepath.EvalSymlinks(path)
		if err != nil {
			return Result{Err: fmt.Errorf("required runtime library unavailable: %s", name)}
		}
		args = append(args, "--ro-bind", source, path)
	}
	loader, e := filepath.EvalSymlinks("/usr/lib64/ld-linux-x86-64.so.2")
	if e != nil {
		return Result{Err: e}
	}
	files := []*os.File{filter, snapshot}
	var executables []*os.File
	defer func() {
		for _, file := range executables {
			file.Close()
		}
	}()
	scratch := 8 << 20
	if dependency != nil {
		archive, e := sealedComponent(ctx, dependency.Archive, dependency.SHA256, 128<<20)
		if e != nil {
			return Result{Err: e}
		}
		defer archive.Close()
		files = append(files, archive)
		args = append(args, "--ro-bind-data", "5", "/work/runtime.tar")
		scratch = 128 << 20
	}
	if evidence != nil {
		if dependency == nil || evidence.file == nil && evidence.view == nil ||
			!evidence.wholeAPK && !evidence.IsTree() && evidence.size > maxEvidenceArchiveBytes {
			return Result{Err: errors.New("invalid acquisition snapshot")}
		}
		target := "/work/acquisition.tar"
		scratch = 384 << 20
		if evidence.IsTree() {
			target = "/work/acquisition"
			scratch = 768 << 20
		}
		if err := mountEvidence(evidence, target, &args, &files); err != nil {
			return Result{Err: err}
		}
		if evidence.view == nil {
			defer files[len(files)-1].Close()
		}
	}
	for _, component := range []struct{ path, hash string }{{resolved, pythonSHA256}, {"/usr/bin/prlimit", c.PrlimitSHA256}} {
		executable, err := sealedComponent(ctx, component.path, component.hash, 64<<20)
		if err != nil {
			return Result{Err: err}
		}
		executables = append(executables, executable)
		files = append(files, executable)
		args = append(args, "--perms", "0500", "--ro-bind-data", fmt.Sprint(len(files)+2), component.path)
	}
	memory := uint64(limits.MemoryMiB) << 20
	address := memory
	if evidence != nil && evidence.WholeAPK() {
		// The file mapping is reclaimable. The interpreter and anonymous
		// allocations retain their independent memory limit.
		address += uint64(evidence.size)
	}
	args = append(args, "--ro-bind", loader, "/usr/lib64/ld-linux-x86-64.so.2", "--ro-bind-data", "4", "/work/module.py", "--proc", "/proc", "--dev", "/dev", "--size", fmt.Sprint(scratch), "--tmpfs", "/tmp", "--chdir", "/work", "--remount-ro", "/", "--seccomp", "3", "--", "/usr/bin/prlimit", fmt.Sprintf("--as=%d:%d", address, address), fmt.Sprintf("--cpu=%d:%d", limits.CPUSeconds, limits.CPUSeconds), "--nofile=64:64", fmt.Sprintf("--fsize=%d:%d", scratch, scratch), "--core=0:0", "--nproc=1:1")
	if address != memory {
		args = append(args, fmt.Sprintf("--data=%d:%d", memory, memory))
	}
	args = append(args, "--", resolved, "-I", "-S", "-B", "/work/module.py")
	cmd := exec.CommandContext(ctx, "/usr/bin/bwrap", args...)
	cmd.ExtraFiles = files
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Dir = "/"
	if stdout != nil {
		// A private extractor can see plaintext and credentials. Its only
		// accepted output is the stream framed and validated by the caller.
		cmd.Stdout, cmd.Stderr = stdout, io.Discard
		cmd.Stdin = bytes.NewReader(input)
		cmd.WaitDelay = 2 * time.Second
		err := cmd.Run()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return checkEvidenceRead(evidence, Result{Err: err})
	}
	result := collect(ctx, cmd, input, limits.OutputBytes)
	if result.Err != nil && strings.Contains(string(result.Output), "namespace") {
		result.Err = fmt.Errorf("sandbox setup denied; no fallback: %w", result.Err)
	}
	return checkEvidenceRead(evidence, result)
}
