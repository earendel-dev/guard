//go:build linux && amd64

package process

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/policy"
)

func TestOriginalAndroidQFPackageInventory(t *testing.T) {
	vendor := os.Getenv("GUARD_TEST_ANDROIDQF")
	if vendor == "" {
		t.Skip("the pinned vendor binary is required")
	}
	python, err := filepath.EvalSymlinks("/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	digest := func(path string) string {
		t.Helper()
		value, err := integrity.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	profile := SandboxConfig{BubblewrapSHA256: digest("/usr/bin/bwrap")}
	pythonHash := digest(python)
	app, _ := policy.AndroidQFPackagePath("com.example.fixture")
	platform, _ := policy.AndroidQFPackagePath("android")
	retained, _ := policy.AndroidQFPackagePath("com.example.retained")
	for _, mode := range []string{"primary", "fallback", "multi"} {
		fallback, multi := mode == "fallback", mode == "multi"
		var seen []policy.Operation
		var coverage AndroidQFCoverage
		folder, cleanup, err := CaptureAndroidQFModuleWithCoverage(t.Context(), profile, vendor, python, pythonHash, AndroidQFPackages,
			func(_ context.Context, op policy.Operation) Result {
				seen = append(seen, op)
				switch op {
				case policy.AndroidQFPackageList:
					if multi {
						return Result{Output: []byte("package:com.example.fixture installer=com.example.store uid:1010001,10001\npackage:android installer=null uid:1000\npackage:com.example.retained installer=null uid:10002\n")}
					}
					if fallback {
						return Result{Output: []byte("malformed inventory\n")}
					}
					return Result{Output: []byte("package:com.example.fixture installer=com.example.store uid:10001\npackage:android installer=null uid:1000\npackage:com.example.retained installer=null uid:10002\n")}
				case policy.AndroidQFPackageOwner:
					return Result{Output: []byte("package:com.example.fixture installer=com.example.store uid:10001\npackage:android installer=null uid:1000\npackage:com.example.retained installer=null uid:10002\n")}
				case policy.AndroidQFPackageUIDs:
					return Result{Output: []byte("package:com.example.fixture uid:10001\npackage:android uid:1000\n")}
				case app:
					return Result{Output: []byte("package:/data/app/fixture/base.apk\npackage:/data/app/fixture/split_en.apk\n")}
				case platform:
					if fallback {
						return Result{}
					}
					return Result{Output: []byte("package:/system/framework/framework-res.apk\n")}
				case retained:
					return Result{}
				case policy.AndroidQFPackageDisabled:
					if fallback {
						return Result{Err: errors.New("simulated classification unavailable")}
					}
					return Result{}
				case policy.AndroidQFPackageSystem:
					return Result{Output: []byte("package:android\n")}
				case policy.AndroidQFPackageThirdParty:
					return Result{Output: []byte("package:com.example.fixture\n")}
				default:
					return Result{Err: errors.New("unexpected device operation")}
				}
			}, &coverage)
		if folder == "" || (mode == "primary" && err != nil) || (mode != "primary" && !errors.Is(err, errAndroidQFIncompleteRead)) {
			t.Fatalf("inventory fallback=%t, requested %v: %v", fallback, seen, err)
		}
		if fallback {
			var gap *AndroidQFPackageGaps
			if !errors.As(err, &gap) || !gap.Fallback || gap.MissingPaths != 1 || gap.MissingClassification != 1 {
				t.Fatalf("inventory did not report its coverage gaps: %v", err)
			}
		} else if gap := coverage.PackageGaps; gap == nil || gap.OutsideInstalled != 1 || gap.MissingPaths != 0 {
			t.Fatal("pathless retained package was counted as an incomplete installed-app read", gap)
		}
		defer cleanup()
		want := []policy.Operation{policy.AndroidQFPackageList}
		if multi {
			if coverage.PackageGaps == nil || !coverage.PackageGaps.OwnerOnly {
				t.Fatal("missing scope warning")
			}
			for _, name := range []string{"transport-all-users.txt", "transport-user0.txt"} {
				if data, err := os.ReadFile(filepath.Join(folder, name)); err != nil || multiUIDInventory(string(data)) != (name == "transport-all-users.txt") {
					t.Fatal(name, err)
				}
			}
			want = append(want, policy.AndroidQFPackageOwner)
		}
		if fallback {
			want = append(want, policy.AndroidQFPackageUIDs)
		}
		want = append(want, app, platform)
		if !fallback {
			want = append(want, retained)
		}
		want = append(want, policy.AndroidQFPackageDisabled, policy.AndroidQFPackageSystem, policy.AndroidQFPackageThirdParty)
		if !slices.Equal(seen, want) {
			t.Fatalf("unexpected phone reads: %v", seen)
		}
		data, err := os.ReadFile(filepath.Join(folder, "packages.json"))
		if err != nil {
			t.Fatal(err)
		}
		var packages []struct {
			Name       string
			Installer  string
			UID        int
			ThirdParty bool `json:"third_party"`
			System     bool
			Files      []struct{ Path, SHA256, LocalName string }
		}
		wantCount := 3
		if fallback {
			wantCount = 2
		}
		if err := json.Unmarshal(data, &packages); err != nil || len(packages) != wantCount {
			t.Fatalf("invalid original inventory: %v", err)
		}
		first, second := packages[0], packages[1]
		wantInstaller, systemFiles := "com.example.store", 1
		if fallback {
			wantInstaller, systemFiles = "", 0
		}
		if first.Name != "com.example.fixture" || first.UID != 10001 || first.Installer != wantInstaller || !first.ThirdParty ||
			len(first.Files) != 2 || first.Files[1].Path != "/data/app/fixture/split_en.apk" || first.Files[1].SHA256 != "" || first.Files[1].LocalName != "" ||
			second.Name != "android" || !second.System || len(second.Files) != systemFiles {
			t.Fatal("original inventory did not preserve expected package metadata")
		}
		files, err := os.ReadDir(filepath.Join(folder, "apks"))
		if err != nil || len(files) != 0 {
			t.Fatal("the inventory-only vendor run created APK copies", err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	folder, _, err := CaptureAndroidQFModule(ctx, profile, vendor, python, pythonHash, AndroidQFPackages,
		func(context.Context, policy.Operation) Result {
			return Result{Err: errors.New("simulated list failure")}
		})
	if folder != "" || !errors.Is(err, errAndroidQFIncompleteRead) || ctx.Err() != nil {
		t.Fatalf("failed inventory left a terminal waiting: %v, %v", err, ctx.Err())
	}
}

func TestAndroidQFRejectsPackagePathOutsideInventory(t *testing.T) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "read"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var seen []policy.Operation
	done := make(chan error, 1)
	go func() {
		done <- serveAndroidQFPackages(t.Context(), listener, func(_ context.Context, op policy.Operation) Result {
			seen = append(seen, op)
			return Result{Output: []byte("package:com.example.fixture installer=null uid:10001\n")}
		}, &AndroidQFPackageGaps{})
	}()
	request := func(op policy.Operation) string {
		t.Helper()
		connection, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		if _, err := io.WriteString(connection, string(op)+"\n"); err != nil {
			t.Fatal(err)
		}
		output, _ := io.ReadAll(connection)
		return string(output)
	}
	if request(policy.AndroidQFPackageList) != "+package:com.example.fixture installer=null uid:10001\n" {
		t.Fatal("inventory request was not served")
	}
	unlisted, _ := policy.AndroidQFPackagePath("com.example.unlisted")
	if request(unlisted) != "" || <-done == nil || !slices.Equal(seen, []policy.Operation{policy.AndroidQFPackageList}) {
		t.Fatal("an unlisted package crossed the read boundary")
	}
}

func TestOwnerInventoryBoundary(t *testing.T) {
	const all = "package:com.example.one installer=null uid:1010001,10001\npackage:com.example.two installer=null uid:1010002"
	const owner = "package:com.example.one installer=null uid:10001"
	if !ownerInventoryMatches(all, owner) {
		t.Fatal("owner missing")
	}
	for _, bad := range []string{owner + "\n" + owner, owner + "0", owner + ",1010001", "package:com.example.two installer=null uid:10002", "package:com.example.one installer=null uid:1010001", ""} {
		if ownerInventoryMatches(all, bad) {
			t.Fatal(bad)
		}
	}
	for _, bad := range []string{all + "\n" + all, owner + ",10002", owner + ",bad", owner + ",1010001,1010002"} {
		if ownerInventoryMatches(bad, owner) {
			t.Fatal(bad)
		}
	}
}
