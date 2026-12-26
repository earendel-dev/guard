// Package broker serializes device access and verifies the approved ADB runtime.
package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/policy"
	"github.com/earendel-dev/guard/core/process"
)

// Device contains transport metadata, not a trust attestation.
type Device struct {
	Serial      string `json:"serial"`
	State       string `json:"state"`
	Description string `json:"description"`
}

// Broker pins the caller-approved runtime and serializes all ADB access.
type Broker struct {
	mu      sync.Mutex
	path    string
	hash    string
	runtime []RuntimePin
	stopped bool
}

// RuntimePin identifies an exact ADB runtime file independently of the executable.
type RuntimePin struct {
	Path   string
	SHA256 string
}

const (
	LinuxADBReviewedSHA256    = "7c8042370cb04ad0f6ead179174d8cc52f119ffbcafdefe6db9a4db49b731f95"
	LinuxADBReviewedVersion   = "37.0.3"
	WindowsADBReviewedVersion = "37.0.3"
	WindowsADBReviewedSHA256  = "bae5ce98846b19caa74a34900850caa8b21d01976932b2ad83baeb5de5651aee"
	WindowsADBPreviousVersion = "37.0.1"
	windowsADB3701SHA256      = "b4a6b455702684652cccf7b46258b29e653538904359a58fd4931cf3ef286b3f"
)

type windowsADBRelease struct{ version, api, usb string }

func reviewedWindowsADB(path, hash string) windowsADBRelease {
	if filepath.IsAbs(path) {
		switch strings.ToLower(hash) {
		case WindowsADBReviewedSHA256:
			return windowsADBRelease{WindowsADBReviewedVersion, "ed20abfb8b423029a2278d3947c1a1235774afd1b0e0e08405591e6f1d237a49",
				"ac658211ac7991ce581f4f2efff86358abdca8eb1bc0f38d7686cbf4215f7c1f"}
		case windowsADB3701SHA256:
			return windowsADBRelease{WindowsADBPreviousVersion, "c1d653030b4bde65d3e07e4d0b0979e17be56df1436cdd15528630f27808050d",
				"0710e894d9b40f71a670c13c694079d564c92c1279da382cfe4850983aaebe1b"}
		}
	}
	return windowsADBRelease{}
}

// ReviewedWindowsADBVersion identifies a known Windows release by its pinned executable.
func ReviewedWindowsADBVersion(path, hash string) string {
	return reviewedWindowsADB(path, hash).version
}

// RequiredRuntimePins returns the mandatory sibling libraries of the reviewed
// Google Platform-Tools Windows executables, including when WSL runs them.
func RequiredRuntimePins(path, hash string) []RuntimePin {
	release := reviewedWindowsADB(path, hash)
	if release.version == "" {
		return nil
	}
	dir := filepath.Dir(path)
	return []RuntimePin{
		{Path: filepath.Join(dir, "AdbWinApi.dll"), SHA256: release.api},
		{Path: filepath.Join(dir, "AdbWinUsbApi.dll"), SHA256: release.usb},
	}
}

// Digest hashes a regular executable without accepting symlinks.
func Digest(path string) (string, error) {
	return integrity.Digest(path)
}

// New requires an absolute path and explicit SHA-256 supplied by a trusted operator.
func New(path, hash string) (*Broker, error) {
	if !filepath.IsAbs(path) || len(hash) != 64 {
		return nil, errors.New("absolute ADB path and verified SHA-256 required")
	}
	b := &Broker{path: path, hash: strings.ToLower(hash), runtime: RequiredRuntimePins(path, hash)}
	if err := b.verify(context.Background()); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Broker) verify(ctx context.Context) error {
	binary, err := integrity.SampleFile(ctx, b.path)
	if err != nil {
		return err
	}
	if binary.SHA256 != b.hash {
		return errors.New("ADB integrity mismatch")
	}
	for _, pin := range b.runtime {
		sample, err := integrity.SampleFileLimit(ctx, pin.Path, 1<<20)
		if err != nil || sample.SHA256 != pin.SHA256 {
			return fmt.Errorf("ADB runtime component failed verification (%s)", filepath.Base(pin.Path))
		}
	}
	return nil
}

// VerifyWindowsClientVersion exercises only the pinned client version command.
// It does not start an ADB server, list transports or contact a phone.
func (b *Broker) VerifyWindowsClientVersion(ctx context.Context) error {
	version := ReviewedWindowsADBVersion(b.path, b.hash)
	if version == "" {
		return errors.New("unreviewed Windows ADB package")
	}
	res := b.run(ctx, []string{"version"})
	if res.Err != nil || res.Truncated {
		return errors.New("reviewed Windows ADB client did not report its version")
	}
	for line := range strings.SplitSeq(string(res.Output), "\n") {
		line = strings.TrimSpace(line)
		if line == "Version "+version || strings.HasPrefix(line, "Version "+version+"-") {
			return nil
		}
	}
	return errors.New("Windows ADB client reported an unexpected release version")
}

// Stop prevents new commands after cancellation or suspected tampering.
func (b *Broker) Stop() { b.mu.Lock(); defer b.mu.Unlock(); b.stopped = true }

// run checks integrity immediately before each serialized invocation.
func (b *Broker) run(ctx context.Context, args []string) process.Result {
	return b.runCommand(ctx, args, false)
}

func (b *Broker) runCommand(ctx context.Context, args []string, binary bool) process.Result {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.verifyRead(ctx); err != nil {
		return process.Result{Err: err}
	}
	if binary {
		return process.RunBinary(ctx, b.path, args)
	}
	return process.Run(ctx, b.path, args, nil, 8<<20, 30*time.Second)
}

// verifyRead requires the broker lock, which also covers command execution.
func (b *Broker) verifyRead(ctx context.Context) error {
	if b.stopped {
		return errors.New("acquisition stopped")
	}
	if err := b.verify(ctx); err != nil {
		if cancelErr := ctx.Err(); cancelErr != nil {
			return cancelErr
		}
		b.stopped = true
		return fmt.Errorf("ADB tampering suspected, new acquisition blocked (%w)", err)
	}
	return nil
}

func (b *Broker) PackagePaths(ctx context.Context, serial, name string) process.Result {
	args, err := policy.PackagePathsArgs(serial, name)
	if err != nil {
		return process.Result{Err: err}
	}
	return b.run(ctx, args)
}

func (b *Broker) APKPackageInventory(ctx context.Context, serial string) process.Result {
	args, err := policy.APKInventoryArgs(serial)
	if err != nil {
		return process.Result{Err: err}
	}
	return b.run(ctx, args)
}

func (b *Broker) ReadAPK(ctx context.Context, serial, source string) process.Result {
	args, err := policy.APKArgs(serial, source)
	if err != nil {
		return process.Result{Err: err}
	}
	return b.runCommand(ctx, args, true)
}

func (b *Broker) ReadOverlayAPK(ctx context.Context, serial, listed, source string) process.Result {
	args, err := policy.OverlayAPKArgs(serial, listed, source)
	if err != nil {
		return process.Result{Err: err}
	}
	return b.runCommand(ctx, args, true)
}

// StreamAPK accepts only validated app-code paths and a bounded host-side sink.
func (b *Broker) StreamAPK(ctx context.Context, serial, source string, destination io.Writer) process.Result {
	args, err := policy.APKStreamArgs(serial, source)
	if err != nil {
		return process.Result{Err: err}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.verifyRead(ctx); err != nil {
		return process.Result{Err: err}
	}
	return process.RunBinaryWhileProgress(ctx, b.path, args, destination, 2*time.Minute)
}

// Devices enumerates transport state without selecting a phone implicitly.
func (b *Broker) Devices(ctx context.Context) ([]Device, error) {
	r := b.run(ctx, []string{"devices", "-l"})
	if r.Err != nil {
		return nil, r.Err
	}
	if r.Truncated {
		return nil, errors.New("device list exceeded limit")
	}
	devices := []Device{}
	for _, line := range strings.Split(string(r.Output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] == "List" || strings.HasPrefix(fields[0], "*") {
			continue
		}
		if fields[1] != "device" && fields[1] != "unauthorized" && fields[1] != "offline" {
			continue
		}
		devices = append(devices, Device{fields[0], fields[1], strings.Join(fields[2:], " ")})
	}
	return devices, nil
}

// Read accepts an operation identifier, never arbitrary ADB or shell arguments.
func (b *Broker) Read(ctx context.Context, serial string, operation policy.Operation) process.Result {
	args, err := policy.Args(serial, operation)
	if err != nil {
		return process.Result{Err: err}
	}
	return b.run(ctx, args)
}

// ReadAndroidQFMetadata accepts only the reviewed fixed vendor diagnostic operations.
func (b *Broker) ReadAndroidQFMetadata(ctx context.Context, serial string, operation policy.Operation) process.Result {
	args, err := policy.AndroidQFMetadataArgs(serial, operation)
	if err != nil {
		return process.Result{Err: err}
	}
	_, fileList := policy.AndroidQFFileRoot(operation)
	if operation == policy.AndroidQFDumpsys || fileList {
		b.mu.Lock()
		defer b.mu.Unlock()
		if err := b.verifyRead(ctx); err != nil {
			return process.Result{Err: err}
		}
		if fileList {
			return process.RunAndroidQFFileList(ctx, b.path, args)
		}
		return process.RunAndroidQFDump(ctx, b.path, args)
	}
	if operation == policy.AndroidQFLogcat || operation == policy.AndroidQFLogcatOld || policy.AndroidQFPackageRead(operation) {
		return b.runCommand(ctx, args, true)
	}
	result := b.run(ctx, args)
	if _, rootLookup := policy.AndroidQFRootBinaryName(operation); rootLookup &&
		len(result.Output) == 0 && !result.Truncated {
		var exit *exec.ExitError
		if errors.As(result.Err, &exit) && exit.ExitCode() == 1 && ctx.Err() == nil {
			// The reviewed which invocation returned a negative lookup.
			result.Err = nil
		}
	}
	return result
}

// ReadExtended accepts only identifiers from the separately consented v2 plan.
func (b *Broker) ReadExtended(ctx context.Context, serial string, operation policy.Operation) process.Result {
	args, err := policy.ExtendedArgs(serial, operation)
	if err != nil {
		return process.Result{Err: err}
	}
	return b.run(ctx, args)
}
