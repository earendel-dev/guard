//go:build linux && amd64

package process

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/policy"
	"golang.org/x/sys/unix"
)

// The stock launcher uses its normal fallback when a collector is unavailable.
// Only exact, reviewed read requests can reach the private socket.
const androidQFBridge = `#!/usr/bin/python3 -I
import os
import re
import socket
import sys

args = sys.argv[1:]
requests = {
    ("shell", "getprop"): b"properties\n",
    ("shell", "cmd settings list system"): b"settings-system\n",
    ("shell", "cmd settings list secure"): b"settings-secure\n",
    ("shell", "cmd settings list global"): b"settings-global\n",
    ("shell", "ps -A"): b"processes\n",
    ("shell", "service list"): b"androidqf-services\n",
    ("shell", "getenforce"): b"androidqf-selinux\n",
    ("shell", "mount"): b"androidqf-mounts\n",
    ("shell", "cat /proc/mounts"): b"androidqf-proc-mounts\n",
    ("shell", "dumpsys"): b"androidqf-dumpsys\n",
    ("shell", "env"): b"androidqf-environment\n",
    ("shell", "logcat", "-d", "-b", "all", '"*:V"'): b"androidqf-logcat\n",
    ("shell", "logcat", "-L", "-b", "all", '"*:V"'): b"androidqf-logcat-old\n",
    ("shell", "pm", "list", "packages", "-U", "-u", "-i"): b"androidqf-packages-list\n",
    ("shell", "pm", "list", "packages", "-U", "-u"): b"androidqf-packages-uids\n",
    ("shell", "pm", "list", "packages", "-U", "-u", "-i", "--user 0"): b"androidqf-packages-owner\n",
    ("shell", "pm", "list", "packages", "-d"): b"androidqf-packages-disabled\n",
    ("shell", "pm", "list", "packages", "-s"): b"androidqf-packages-system\n",
    ("shell", "pm", "list", "packages", "-3"): b"androidqf-packages-third-party\n",
}
if len(args) == 6 and args[2:5] == ["shell", "pm", "path"] and len(args[5]) <= 255 and re.fullmatch(r"android|[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+", args[5]):
    requests[tuple(args[2:])] = ("androidqf-package-path:" + args[5] + "\n").encode("ascii")
for name in ("su", "busybox", "supersu", "Superuser.apk", "KingoUser.apk", "SuperSu.apk",
             "magisk", "magiskhide", "magiskinit", "magiskpolicy"):
    requests[("shell", "which -a ", name)] = ("androidqf-root-" + name + "\n").encode("ascii")
for root in ("system", "system_ext", "vendor", "cust", "product", "apex", "data/local/tmp"):
    requests[("shell", "find", "'/" + root + "/'", "-type", "f", "2>", "/dev/null")] = ("androidqf-files-" + root + "\n").encode("ascii")
if args == ["devices"]:
    print("List of devices attached\nGUARD-USB\tdevice")
elif args == ["kill-server"]:
    pass
elif args[:2] != ["-s", "GUARD-USB"]:
    sys.exit(1)
elif args[2:] == ["get-state"]:
    print("device")
elif args[2:] == ["shell", "getprop ro.product.cpu.abi"]:
    print("unavailable")
elif args[2:] == ["shell", "env"] and "GUARD_ANDROIDQF_ENVIRONMENT" not in os.environ:
    print("TMPDIR=/tmp")
elif request := requests.get(tuple(args[2:])):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(95 if request.startswith((b"androidqf-logcat", b"androidqf-dumpsys", b"androidqf-files-")) else 35)
        client.connect("/transport/read")
        client.sendall(request)
        if client.recv(1) != b"+":
            sys.exit(1)
        while data := client.recv(65536):
            sys.stdout.buffer.write(data)
else:
    sys.exit(1)
`

const androidQFReadTimeout = 35 * time.Second

func captureAndroidQFModule(parent context.Context, profile SandboxConfig, vendor, python, pythonHash string, module AndroidQFModule, plan []androidQFRead, read func(context.Context, policy.Operation) Result, coverage *AndroidQFCoverage) (string, func(), error) {
	readTimeout := androidQFReadTimeout
	if module == AndroidQFLogcat || module == AndroidQFDumpsys || module == AndroidQFFiles {
		readTimeout = 95 * time.Second
	}
	timeout := 20*time.Second + readTimeout*time.Duration(len(plan))
	if module == AndroidQFPackages {
		// Each stock inventory row can trigger an authorized USB read. A large
		// list on a busy WSL host can need more than ten minutes to finish.
		timeout = 20 * time.Minute
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	helper, err := integrity.SampleFileLimit(ctx, "/usr/bin/bwrap", 64<<20)
	if err != nil || helper.SHA256 != profile.BubblewrapSHA256 {
		return "", nil, errors.New("AndroidQF sandbox helper integrity mismatch")
	}
	python, err = filepath.EvalSymlinks(python)
	if err != nil {
		return "", nil, err
	}
	match := systemPython.FindStringSubmatch(python)
	if match == nil {
		return "", nil, errors.New("reviewed Python transport interpreter required")
	}
	var filesystem unix.Statfs_t
	if err := unix.Statfs("/dev/shm", &filesystem); err != nil || filesystem.Type != unix.TMPFS_MAGIC {
		return "", nil, errors.New("volatile storage required for AndroidQF")
	}
	scratch, err := os.MkdirTemp("/dev/shm", "guard-androidqf-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(scratch) }
	keep := false
	defer func() {
		if !keep {
			cleanup()
		}
	}()
	output, transport := filepath.Join(scratch, "evidence"), filepath.Join(scratch, "transport")
	for _, directory := range []string{output, transport} {
		if err := os.Mkdir(directory, 0700); err != nil {
			return "", nil, err
		}
	}
	socket, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(transport, "read"), Net: "unix"})
	if err != nil {
		return "", nil, err
	}
	defer socket.Close()
	binary, err := sealedComponent(ctx, vendor, AndroidQFSHA256, 32<<20)
	if err != nil {
		return "", nil, err
	}
	defer binary.Close()
	interpreter, err := sealedComponent(ctx, python, pythonHash, 32<<20)
	if err != nil {
		return "", nil, err
	}
	defer interpreter.Close()
	shim, err := sealedBytes("guard-androidqf-bridge", []byte(androidQFBridge))
	if err != nil {
		return "", nil, err
	}
	defer shim.Close()
	stdlib := "/usr/lib/python" + match[1]
	args := []string{"--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session",
		"--clearenv", "--cap-drop", "ALL", "--setenv", "PATH", "/bridge", "--setenv", "HOME", "/tmp",
		"--setenv", "LC_ALL", "C.UTF-8", "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
		"--bind", output, "/capture", "--ro-bind", transport, "/transport", "--ro-bind", stdlib, stdlib,
		"--dir", "/usr/bin", "--symlink", filepath.Base(python), "/usr/bin/python3",
		"--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
		"--dev", "/dev", "--proc", "/proc", "--size", "16777216", "--tmpfs", "/tmp",
		"--perms", "0500", "--ro-bind-data", "3", "/engine/androidqf",
		"--perms", "0500", "--ro-bind-data", "4", python,
		"--perms", "0500", "--ro-bind-data", "5", "/bridge/adb"}
	for _, name := range []string{"libc.so.6", "libm.so.6", "libz.so.1", "libexpat.so.1", "ld-linux-x86-64.so.2"} {
		library := "/usr/lib/x86_64-linux-gnu/" + name
		resolved, err := filepath.EvalSymlinks(library)
		if err != nil {
			return "", nil, err
		}
		args = append(args, "--ro-bind", resolved, library)
		if name == "ld-linux-x86-64.so.2" {
			args = append(args, "--ro-bind", resolved, "/usr/lib64/"+name)
		}
	}
	if module == AndroidQFPackages {
		args = append(args, "--setenv", "TERM", "xterm")
	}
	if module == AndroidQFEnvironment {
		args = append(args, "--setenv", "GUARD_ANDROIDQF_ENVIRONMENT", "1")
	}
	args = append(args, "--chdir", "/tmp", "--remount-ro", "/", "--", "/engine/androidqf",
		"-serial", "GUARD-USB", "-module", string(module), "-output", "/capture")
	if module == AndroidQFPackages {
		args = append(args, "-fast")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/bwrap", args...)
	cmd.ExtraFiles = []*os.File{binary, interpreter, shim}
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	done := make(chan error, 1)
	var observedFilePaths map[string]bool
	originalRead := read
	var inventory, owner, diagnostics []byte
	read = func(ctx context.Context, op policy.Operation) Result {
		r := originalRead(ctx, op)
		if r.Truncated {
			coverage.Truncated = true
		}
		if errors.Is(r.Err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			coverage.TimedOut = true
		}
		if op == policy.AndroidQFDumpsys && len(r.Stderr) > 0 {
			diagnostics = r.Stderr
			coverage.Diagnostics = true
		}
		if op == policy.AndroidQFPackageList && r.Err == nil && !r.Truncated && len(r.Stderr) == 0 && len(r.Output) <= 8<<20 && multiUIDInventory(string(r.Output)) {
			// Never infer an owner from UID order. Ask the fixed broker for
			// its user 0 view and verify each identity against the original.
			scoped := originalRead(ctx, policy.AndroidQFPackageOwner)
			if scoped.Err == nil && !scoped.Truncated && len(scoped.Stderr) == 0 && len(scoped.Output) <= 8<<20 && ownerInventoryMatches(string(r.Output), string(scoped.Output)) {
				inventory, owner = r.Output, scoped.Output
				coverage.PackageGaps.OwnerOnly = true
				return scoped
			}
		}
		return r
	}
	go func() {
		if module == AndroidQFPackages {
			coverage.PackageGaps = &AndroidQFPackageGaps{}
			done <- serveAndroidQFPackages(ctx, socket, read, coverage.PackageGaps)
			return
		}
		if module == AndroidQFFiles {
			coverage.FileScope = &AndroidQFFileScope{}
			observedFilePaths = make(map[string]bool)
			done <- serveAndroidQFFiles(ctx, socket, output, plan, read, coverage.FileScope, observedFilePaths)
			return
		}
		var readErr error
		for index, request := range plan {
			selectedRead := read
			if module == AndroidQFEnvironment && index == 0 {
				// The launcher gets the synthetic bootstrap path. Only the module's
				// later env call can reach the authorized USB transport.
				selectedRead = func(context.Context, policy.Operation) Result {
					return Result{Output: []byte("TMPDIR=/tmp\n")}
				}
			}
			if err := serveAndroidQFRead(ctx, socket, request.op, selectedRead); err != nil {
				readErr = errors.Join(readErr, err)
				if (module != AndroidQFMounts && module != AndroidQFRoot) || !errors.Is(err, errAndroidQFIncompleteRead) {
					break
				}
			}
		}
		done <- readErr
	}()
	var result Result
	if module == AndroidQFPackages {
		result = runAndroidQFPackagePrompt(ctx, cmd)
	} else {
		result = collect(ctx, cmd, []byte("\n"), 64<<10)
	}
	_ = socket.Close()
	readErr := <-done
	if coverage.FileScope != nil && !coverage.FileScope.complete() {
		readErr = errors.Join(readErr, coverage.FileScope)
	}
	if result.Truncated {
		return "", nil, errors.New("AndroidQF diagnostics exceeded the output limit")
	}
	if result.Err != nil {
		return "", nil, fmt.Errorf("AndroidQF could not complete its isolated run: %w", errors.Join(result.Err, readErr))
	}
	preserved, expected := 0, 0
	for _, request := range plan {
		if request.file == "" {
			continue
		}
		expected++
		file := filepath.Join(output, request.file)
		info, err := os.Lstat(file)
		if err == nil && info.Mode().IsRegular() && info.Size() > 0 {
			if module == AndroidQFMounts {
				data, err := integrity.ReadFileBounded(file, 4<<20)
				var mounts []string
				if err != nil || json.Unmarshal(data, &mounts) != nil || len(mounts) == 0 {
					continue
				}
			}
			if module == AndroidQFFiles && !accountAndroidQFFiles(file, observedFilePaths) {
				continue
			}
			preserved++
		}
	}
	if preserved != expected {
		readErr = errors.Join(readErr, fmt.Errorf("AndroidQF produced %d of %d expected files", preserved, expected))
	}
	if preserved == 0 || ctx.Err() != nil {
		return "", nil, errors.Join(readErr, ctx.Err())
	}
	for name, raw := range map[string][]byte{"transport-all-users.txt": inventory, "transport-user0.txt": owner, "transport-dumpsys-stderr.txt": diagnostics} {
		if len(raw) > 0 {
			if err := saveQFTransport(output, name, raw); err != nil {
				return "", nil, err
			}
		}
	}
	if coverage.Diagnostics || len(owner) > 0 {
		readErr = errors.Join(readErr, errAndroidQFIncompleteRead)
	}
	keep = true
	return output, cleanup, readErr
}

func serveAndroidQFRead(ctx context.Context, socket *net.UnixListener, expected policy.Operation, read func(context.Context, policy.Operation) Result) error {
	limit, writeTime := 1<<20, 35*time.Second
	if expected == policy.AndroidQFLogcat || expected == policy.AndroidQFLogcatOld || expected == policy.AndroidQFDumpsys {
		limit, writeTime = 32<<20, 95*time.Second
	}
	if expected == policy.AndroidQFDumpsys {
		limit = AndroidQFDumpLimit
	}
	return serveAndroidQFRequest(ctx, socket, expected, writeTime, func(ctx context.Context) ([]byte, error) {
		result := read(ctx, expected)
		_, rootLookup := policy.AndroidQFRootBinaryName(expected)
		if result.Err != nil || result.Truncated || (!rootLookup && len(result.Output) == 0) || len(result.Output) > limit {
			return nil, errAndroidQFIncompleteRead
		}
		return result.Output, nil
	})
}

func serveAndroidQFRequest(ctx context.Context, socket *net.UnixListener, expected policy.Operation, writeTime time.Duration, read func(context.Context) ([]byte, error)) error {
	connection, err := socket.AcceptUnix()
	if err != nil {
		return err
	}
	defer connection.Close()
	if err := connection.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	name, err := bufio.NewReader(io.LimitReader(connection, int64(len(expected)+1))).ReadString('\n')
	if err != nil || name != string(expected)+"\n" {
		return errors.New("AndroidQF requested a read outside the module profile")
	}
	if err := connection.SetWriteDeadline(time.Now().Add(writeTime)); err != nil {
		return err
	}
	readCtx, cancel := context.WithTimeout(ctx, writeTime-2*time.Second)
	defer cancel()
	output, err := read(readCtx)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(connection, "+"); err != nil {
		return err
	}
	_, err = connection.Write(output)
	return err
}

// The vendor worker can write to its capture folder. Never follow a link,
// replace an existing file, or open a pipe supplied by that worker.
func saveQFTransport(output, name string, raw []byte) error {
	f, err := os.OpenFile(filepath.Join(output, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(raw)
	return errors.Join(writeErr, f.Close())
}
