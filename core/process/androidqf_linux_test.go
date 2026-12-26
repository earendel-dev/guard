//go:build linux && amd64

package process

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/policy"
)

func TestOriginalAndroidQFUsesOnlyBrokeredReads(t *testing.T) {
	vendor := os.Getenv("GUARD_TEST_ANDROIDQF")
	if vendor == "" {
		t.Skip("the pinned vendor binary is required")
	}
	python, err := filepath.EvalSymlinks("/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	digest := func(path string) string {
		digest, err := integrity.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	profile := SandboxConfig{BubblewrapSHA256: digest("/usr/bin/bwrap")}
	var requests atomic.Int32
	const sample = "[ro.product.model]: [Synthetic device]"
	path, cleanup, err := CaptureAndroidQFModule(t.Context(), profile, vendor, python, digest(python), AndroidQFProperties, func(_ context.Context, operation policy.Operation) Result {
		if operation != policy.Properties {
			return Result{Err: errors.New("unexpected property read")}
		}
		requests.Add(1)
		return Result{Output: []byte(sample + "\n")}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	raw, err := os.ReadFile(filepath.Join(path, "getprop.txt"))
	if err != nil || string(raw) != sample || requests.Load() != 1 {
		t.Fatal("wrong evidence or read count", err, requests.Load())
	}
	failedPath, _, err := CaptureAndroidQFModule(t.Context(), profile, vendor, python, digest(python), AndroidQFProperties, func(context.Context, policy.Operation) Result {
		return Result{Err: errors.New("imitation of disconnected transport")}
	})
	if err == nil || failedPath != "" {
		t.Fatal("a failed phone read was represented as a complete capture")
	}
	const processes = "USER PID PPID NAME\nroot 1 0 init"
	processFolder, removeProcesses, err := CaptureAndroidQFModule(t.Context(), profile, vendor, python, digest(python), AndroidQFProcesses,
		func(_ context.Context, op policy.Operation) Result {
			if op != "processes" {
				return Result{Err: errors.New("unexpected process read")}
			}
			return Result{Output: []byte(processes + "\n")}
		})
	if err != nil {
		t.Fatal(err)
	}
	defer removeProcesses()
	raw, err = os.ReadFile(filepath.Join(processFolder, "processes.txt"))
	if err != nil || string(raw) != processes {
		t.Fatal("original process module did not preserve the returned process rows", err)
	}
	for _, module := range []AndroidQFModule{AndroidQFSELinux, AndroidQFServices, AndroidQFDumpsys} {
		var command policy.Operation
		folder, cleanup, err := CaptureAndroidQFModule(t.Context(), profile, vendor, python, digest(python), module, func(_ context.Context, read policy.Operation) Result {
			command = read
			return Result{Output: []byte("fixture\n")}
		})
		if err != nil {
			t.Fatal(module, err)
		}
		defer cleanup()
		data, err := os.ReadFile(filepath.Join(folder, string(module)+".txt"))
		if err != nil || string(data) != "fixture" || command != policy.Operation("androidqf-"+string(module)) {
			t.Fatalf("unexpected %s output or read: %v, %v", module, err, command)
		}
	}
	var cov AndroidQFCoverage
	dump, cleanDump, dumpErr := CaptureAndroidQFModuleWithCoverage(t.Context(), profile, vendor, python, digest(python), AndroidQFDumpsys, func(_ context.Context, op policy.Operation) Result {
		return Result{Output: []byte(strings.Repeat("x", 33<<20)), Stderr: []byte("unavailable service")}
	}, &cov)
	if dump == "" || !errors.Is(dumpErr, errAndroidQFIncompleteRead) || !cov.Diagnostics || cov.Truncated {
		t.Fatal("missing dump or warning", dumpErr)
	}
	defer cleanDump()
	if info, err := os.Stat(filepath.Join(dump, "dumpsys.txt")); err != nil || info.Size() != 33<<20 {
		t.Fatal("dump shortened", err)
	}
	if raw, err := os.ReadFile(filepath.Join(dump, "transport-dumpsys-stderr.txt")); err != nil || string(raw) != "unavailable service" {
		t.Fatal("lost diagnostic", err)
	}
	var environmentReads []policy.Operation
	environment, cleanEnvironment, err := CaptureAndroidQFModule(t.Context(), profile, vendor, python, digest(python), AndroidQFEnvironment,
		func(_ context.Context, read policy.Operation) Result {
			environmentReads = append(environmentReads, read)
			return Result{Output: []byte("PATH=/synthetic/bin\nTMPDIR=/synthetic/fixture\n")}
		})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanEnvironment()
	data, err := os.ReadFile(filepath.Join(environment, "env.txt"))
	if err != nil || string(data) != "PATH=/synthetic/bin\nTMPDIR=/synthetic/fixture" || !slices.Equal(environmentReads, []policy.Operation{policy.AndroidQFEnvironment}) {
		t.Fatalf("environment did not preserve the one module read independently of startup: %v, %v", environmentReads, err)
	}
	var fileReads []string
	files, cleanFiles, err := CaptureAndroidQFModule(t.Context(), profile, vendor, python, digest(python), AndroidQFFiles,
		func(_ context.Context, operation policy.Operation) Result {
			root, allowed := policy.AndroidQFFileRoot(operation)
			if !allowed {
				return Result{Err: errors.New("unreviewed fixture read")}
			}
			fileReads = append(fileReads, root)
			switch root {
			case "/system/":
				return Result{Output: []byte("/system/bin/fixture\r\n/system/app/Example App.apk\r\n")}
			case "/vendor/":
				return Result{Output: []byte("/vendor/firmware/test.bin\n")}
			case "/data/local/tmp/":
				return Result{Output: []byte("/data/local/tmp/inert-fixture\n")}
			case "/cust/":
				return Result{}
			case "/system_ext/":
				return Result{Stderr: []byte("find: '/system_ext/': No such file or directory\r\n")}
			case "/product/":
				return Result{Output: []byte("/product/readable.txt\n/product/incomplete"), Stderr: []byte("find: /product/private: Permission denied\n")}
			case "/apex/":
				return Result{Output: []byte("/apex/../data/fixture\n")}
			default:
				return Result{Err: errors.New("fixture root missing")}
			}
		})
	var fileScope *AndroidQFFileScope
	if files == "" || !errors.As(err, &fileScope) || fileScope.Paths != 5 ||
		!slices.Equal(fileReads, []string{"/system/", "/system_ext/", "/vendor/", "/cust/", "/product/", "/apex/", "/data/local/tmp/"}) ||
		!slices.Equal(fileScope.AvailableRoots, []string{"/system/", "/vendor/", "/data/local/tmp/"}) ||
		!slices.Equal(fileScope.EmptyRoots, []string{"/cust/"}) ||
		!slices.Equal(fileScope.AbsentRoots, []string{"/system_ext/"}) ||
		!slices.Equal(fileScope.PartialRoots, []string{"/product/"}) ||
		!slices.Equal(fileScope.UnavailableRoots, []string{"/apex/"}) {
		t.Fatalf("wrong system folder coverage: %v, %v", fileReads, err)
	}
	defer cleanFiles()
	data, err = os.ReadFile(filepath.Join(files, "files.json"))
	var fileRows []struct {
		Path string `json:"path"`
	}
	if err != nil || json.Unmarshal(data, &fileRows) != nil || len(fileRows) != 5 ||
		fileRows[0].Path != "/system/bin/fixture" || fileRows[1].Path != "/system/app/Example App.apk" ||
		fileRows[2].Path != "/vendor/firmware/test.bin" || fileRows[3].Path != "/product/readable.txt" || fileRows[4].Path != "/data/local/tmp/inert-fixture" {
		t.Fatal("original AndroidQF did not preserve the reviewed system path inventory", err)
	}
	transport, err := os.ReadFile(filepath.Join(files, "transport-system.txt"))
	if err != nil || string(transport) != "/system/bin/fixture\r\n/system/app/Example App.apk\r\n" {
		t.Fatal("Windows ADB transport bytes were not retained", err)
	}
	const mountFixture = "/dev/block/dm-1 on /system type ext4 (ro,seclabel)"
	var mountsRead []policy.Operation
	folder, remove, err := CaptureAndroidQFModule(t.Context(), profile, vendor, python, digest(python), AndroidQFMounts, func(_ context.Context, read policy.Operation) Result {
		mountsRead = append(mountsRead, read)
		if read == policy.AndroidQFMounts {
			return Result{Err: errors.New("one source unavailable")}
		}
		return Result{Output: []byte(mountFixture + "\n")}
	})
	if folder == "" || !errors.Is(err, errAndroidQFIncompleteRead) || !slices.Equal(mountsRead, []policy.Operation{policy.AndroidQFMounts, policy.AndroidQFProcMounts}) {
		t.Fatalf("failed to retain the second mount source: %v, %v", mountsRead, err)
	}
	defer remove()
	data, err = os.ReadFile(filepath.Join(folder, "mounts.json"))
	var lines []string
	if err != nil || json.Unmarshal(data, &lines) != nil || !slices.Equal(lines, []string{mountFixture}) {
		t.Fatalf("unexpected saved mount contents: %q (%v)", data, err)
	}
	var rootRequests []policy.Operation
	folder, remove, err = CaptureAndroidQFModule(t.Context(), profile, vendor, python, digest(python), AndroidQFRoot, func(_ context.Context, read policy.Operation) Result {
		rootRequests = append(rootRequests, read)
		switch read {
		case "androidqf-root-su":
			return Result{Output: []byte("/fixture/bin/su\n")}
		case "androidqf-root-magisk":
			return Result{Err: errors.New("test transport failure")}
		default:
			return Result{}
		}
	})
	if folder == "" || !errors.Is(err, errAndroidQFIncompleteRead) || !slices.Equal(rootRequests, policy.AndroidQFRootBinaryOperations()) {
		t.Fatalf("incorrect root module accounting: %v, %v", rootRequests, err)
	}
	defer remove()
	data, err = os.ReadFile(filepath.Join(folder, "root_binaries.json"))
	if err != nil || json.Unmarshal(data, &lines) != nil || !slices.Equal(lines, []string{"/fixture/bin/su"}) {
		t.Fatalf("unexpected saved root lookup results: %q (%v)", data, err)
	}
	logFixture := strings.Repeat("06-01 00:00:00.000 120 123 I Fixture: inert log entry\n", 25000)
	folder, remove, err = CaptureAndroidQFModule(t.Context(), profile, vendor, python, digest(python), AndroidQFLogcat, func(_ context.Context, op policy.Operation) Result {
		if op == policy.AndroidQFLogcat {
			return Result{Output: []byte(logFixture)}
		}
		return Result{Err: errors.New("previous boot log unavailable")}
	})
	if folder == "" || !errors.Is(err, errAndroidQFIncompleteRead) {
		t.Fatalf("no partial logcat output: %v", err)
	}
	defer remove()
	data, err = os.ReadFile(filepath.Join(folder, "logcat.txt"))
	if err != nil || string(data) != strings.TrimSpace(logFixture) {
		t.Fatal("AndroidQF did not preserve the expected full current log", err)
	}
	for _, failSecure := range []bool{false, true} {
		var seen []policy.Operation
		folder, remove, err := CaptureAndroidQFModule(t.Context(), profile, vendor, python, digest(python), AndroidQFSettings, func(_ context.Context, op policy.Operation) Result {
			seen = append(seen, op)
			if failSecure && op == "settings-secure" {
				return Result{Err: errors.New("simulated settings disconnect")}
			}
			return Result{Output: []byte(string(op) + "=fixture\n")}
		})
		if folder == "" {
			t.Fatal("no saved settings", err)
		}
		defer remove()
		want := []policy.Operation{"settings-system", "settings-secure", "settings-global"}
		if failSecure {
			want = want[:2]
		}
		if !slices.Equal(seen, want) || (err != nil) != failSecure {
			t.Fatalf("unexpected settings coverage: %v, %v", seen, err)
		}
		for _, namespace := range []string{"system", "secure", "global"} {
			raw, err := os.ReadFile(filepath.Join(folder, "settings_"+namespace+".txt"))
			if failSecure && namespace != "system" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unexpected %s settings after disconnect: %v", namespace, err)
				}
			} else if err != nil || string(raw) != "settings-"+namespace+"=fixture" {
				t.Fatalf("incorrect original output for %s: %v", namespace, err)
			}
		}
	}
}

func TestTransportPreservationRejectsCollisions(t *testing.T) {
	dir := t.TempDir()
	if err := saveQFTransport(dir, "existing", []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("existing", filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alias", "existing"} {
		if err := saveQFTransport(dir, name, []byte("replacement")); !os.IsExist(err) {
			t.Fatal("accepted collision", name, err)
		}
	}
	if data, err := os.ReadFile(filepath.Join(dir, "existing")); err != nil || string(data) != "fixture" {
		t.Fatal("transport overwritten", err)
	}
}
