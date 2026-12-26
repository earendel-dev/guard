//go:build linux && amd64

package process

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/policy"
	"golang.org/x/sys/unix"
)

// The stock packages module asks about APK downloads even in fast mode.
// Give the original prompt a private terminal and select its inventory-only option.
func runAndroidQFPackagePrompt(parent context.Context, cmd *exec.Cmd) Result {
	masterFD, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return Result{Err: err}
	}
	terminal := os.NewFile(uintptr(masterFD), "androidqf-terminal")
	defer terminal.Close()
	if err := unix.IoctlSetPointerInt(masterFD, unix.TIOCSPTLCK, 0); err != nil {
		return Result{Err: err}
	}
	slave, err := unix.IoctlGetInt(masterFD, unix.TIOCGPTN)
	if err != nil {
		return Result{Err: err}
	}
	child, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", slave), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return Result{Err: err}
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = child, child, child
	err = cmd.Start()
	_ = child.Close()
	if err != nil {
		return Result{Err: err}
	}
	// Keep just enough of the previous read to match a prompt split across reads.
	var window []byte
	var chunk [4096]byte
	var promptErr error
	selected, finished := false, false
	for {
		n, readErr := terminal.Read(chunk[:])
		window = append(window, chunk[:n]...)
		switch {
		case !selected && bytes.Contains(window, []byte("Do not download any")):
			_, promptErr = io.WriteString(terminal, "\x1b[B\x1b[B\r")
			selected = true
			window = window[:0]
		case !finished && bytes.Contains(window, []byte(" to finish ...")):
			_, promptErr = io.WriteString(terminal, "\r")
			finished = true
		}
		if len(window) > 80 {
			window = window[:copy(window, window[len(window)-80:])]
		}
		if promptErr != nil {
			_ = cmd.Process.Kill()
			break
		}
		if readErr != nil {
			// Linux emits EIO when the last slave descriptor closes.
			if !errors.Is(readErr, unix.EIO) && !errors.Is(readErr, io.EOF) {
				promptErr = readErr
				_ = cmd.Process.Kill()
			}
			break
		}
	}
	err = errors.Join(cmd.Wait(), promptErr)
	if parent.Err() != nil {
		err = parent.Err()
	} else if err == nil && !selected {
		err = errors.New("AndroidQF did not reach the inventory-only selection")
	}
	return Result{Err: err}
}

func serveAndroidQFPackages(ctx context.Context, socket *net.UnixListener, read func(context.Context, policy.Operation) Result, gaps *AndroidQFPackageGaps) error {
	defer socket.Close()
	var paths []policy.Operation
	primary := false
	for _, op := range []policy.Operation{policy.AndroidQFPackageList, policy.AndroidQFPackageUIDs, policy.AndroidQFPackageOwner} {
		err := serveAndroidQFPackageRead(ctx, socket, op, read, func(output string) bool {
			paths = androidQFPackagePaths(output, op)
			return len(paths) > 0
		})
		if err == nil {
			primary = op == policy.AndroidQFPackageList
			break
		}
		if !errors.Is(err, errAndroidQFIncompleteRead) {
			return err
		}
		paths = nil
	}
	if len(paths) == 0 {
		return errAndroidQFIncompleteRead
	}
	gaps.Fallback = !primary
	var noPath []string
	for _, op := range paths {
		empty := false
		err := serveAndroidQFRequest(ctx, socket, op, androidQFReadTimeout, func(ctx context.Context) ([]byte, error) {
			result := read(ctx, op)
			if !result.Truncated && len(result.Stderr) == 0 && ctx.Err() == nil {
				var exit *exec.ExitError
				empty = len(bytes.TrimSpace(result.Output)) == 0 &&
					(result.Err == nil || errors.As(result.Err, &exit) && exit.ExitCode() == 1)
				if result.Err == nil && len(result.Output) <= 8<<20 && validAndroidQFPackageFiles(strings.TrimSpace(string(result.Output))) {
					return result.Output, nil
				}
			}
			return nil, errAndroidQFIncompleteRead
		})
		if errors.Is(err, errAndroidQFIncompleteRead) {
			if empty {
				name, _ := policy.AndroidQFPackagePathName(op)
				noPath = append(noPath, name)
				continue
			}
			gaps.MissingPaths++
			continue
		}
		if err != nil {
			return err
		}
	}
	installed := make(map[string]bool)
	installedViewComplete := true
	for _, op := range []policy.Operation{policy.AndroidQFPackageDisabled, policy.AndroidQFPackageSystem, policy.AndroidQFPackageThirdParty} {
		err := serveAndroidQFPackageRead(ctx, socket, op, read, func(output string) bool {
			if !validAndroidQFPackageFilter(output) {
				return false
			}
			if op != policy.AndroidQFPackageDisabled && output != "" {
				for line := range strings.SplitSeq(output, "\n") {
					installed[strings.TrimPrefix(strings.TrimSpace(line), "package:")] = true
				}
			}
			return true
		})
		if errors.Is(err, errAndroidQFIncompleteRead) {
			gaps.MissingClassification++
			if op != policy.AndroidQFPackageDisabled {
				installedViewComplete = false
			}
			continue
		}
		if err != nil {
			return err
		}
	}
	for _, name := range noPath {
		if installedViewComplete && len(installed) > 0 && !installed[name] {
			gaps.OutsideInstalled++
		} else {
			gaps.MissingPaths++
		}
	}
	if gaps.Fallback || gaps.MissingPaths != 0 || gaps.MissingClassification != 0 {
		return gaps
	}
	return nil
}

func serveAndroidQFPackageRead(ctx context.Context, socket *net.UnixListener, op policy.Operation, read func(context.Context, policy.Operation) Result, valid func(string) bool) error {
	return serveAndroidQFRequest(ctx, socket, op, androidQFReadTimeout, func(ctx context.Context) ([]byte, error) {
		result := read(ctx, op)
		if result.Err != nil || result.Truncated || len(result.Stderr) != 0 || len(result.Output) > 8<<20 || !valid(strings.TrimSpace(string(result.Output))) {
			return nil, errAndroidQFIncompleteRead
		}
		return result.Output, nil
	})
}

func androidQFPackagePaths(output string, op policy.Operation) []policy.Operation {
	var paths []policy.Operation
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		want := 2
		if op != policy.AndroidQFPackageUIDs {
			want = 3
		}
		if len(fields) != want {
			return nil
		}
		name, prefixed := strings.CutPrefix(fields[0], "package:")
		request, valid := policy.AndroidQFPackagePath(name)
		if !prefixed || !valid {
			return nil
		}
		uidField := fields[1]
		if op == policy.AndroidQFPackageList {
			uidField = fields[2]
			if !strings.HasPrefix(fields[1], "installer=") {
				return nil
			}
		}
		// The upstream owner fallback reads the second field as the UID.
		// Reject installer-first output there to avoid emitting a false UID of 0.
		if op == policy.AndroidQFPackageOwner && !strings.HasPrefix(fields[2], "installer=") {
			return nil
		}
		uid, prefixed := strings.CutPrefix(uidField, "uid:")
		number, err := strconv.ParseInt(uid, 10, 32)
		if !prefixed || err != nil || number < 0 {
			return nil
		}
		paths = append(paths, request)
	}
	return paths
}

func validAndroidQFPackageFilter(output string) bool {
	if output == "" {
		return true
	}
	for line := range strings.SplitSeq(output, "\n") {
		name, prefixed := strings.CutPrefix(strings.TrimSpace(line), "package:")
		if !prefixed || !policy.ValidPackageID(name) {
			return false
		}
	}
	return true
}

func validAndroidQFPackageFiles(output string) bool {
	for line := range strings.SplitSeq(output, "\n") {
		file, prefixed := strings.CutPrefix(strings.TrimSpace(line), "package:")
		if !prefixed || !path.IsAbs(file) || path.Clean(file) != file || !utf8.ValidString(file) || strings.ContainsFunc(file, unicode.IsControl) {
			return false
		}
	}
	return true
}

func multiUIDInventory(s string) bool {
	for line := range strings.SplitSeq(s, "\n") {
		if _, uid, ok := strings.Cut(line, " uid:"); ok && strings.Contains(uid, ",") {
			return true
		}
	}
	return false
}

// Only accept owner identities present in the original all-user inventory.
func ownerInventoryMatches(all, owner string) bool {
	owners := map[string]string{}
	seen := map[string]bool{}
	for line := range strings.SplitSeq(strings.TrimSpace(all), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || !strings.HasPrefix(f[1], "installer=") || !strings.HasPrefix(f[2], "uid:") {
			return false
		}
		name, pref := strings.CutPrefix(f[0], "package:")
		if !pref || !policy.ValidPackageID(name) || seen[f[0]] || len(seen) >= 4096 {
			return false
		}
		seen[f[0]] = true
		uids := map[uint64]bool{}
		for field := range strings.SplitSeq(strings.TrimPrefix(f[2], "uid:"), ",") {
			u, err := strconv.ParseUint(field, 10, 31)
			if err != nil || strconv.FormatUint(u, 10) != field || uids[u/100000] || len(uids) >= 128 {
				return false
			}
			uids[u/100000] = true
			if u < 100000 {
				owners[f[0]] = "uid:" + field
			}
		}
	}
	if len(owners) == 0 {
		return false
	}
	for line := range strings.SplitSeq(strings.TrimSpace(owner), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || !strings.HasPrefix(f[1], "installer=") || owners[f[0]] != f[2] {
			return false
		}
		delete(owners, f[0])
	}
	return len(owners) == 0
}
