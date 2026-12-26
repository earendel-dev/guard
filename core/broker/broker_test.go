package broker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/policy"
)

// TestIntegrityAndPolicy verifies provenance checks occur before execution.
func TestIntegrityAndPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture")
	os.WriteFile(path, []byte("not executable"), 0600)
	hash, e := Digest(path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = New(path, "bad"); e == nil {
		t.Fatal("bad hash accepted")
	}
	if _, e = New("relative", hash); e == nil {
		t.Fatal("relative executable accepted")
	}
	b, e := New(path, hash)
	if e != nil {
		t.Fatal(e)
	}
	if b.Read(context.Background(), "ABC", policy.Operation("wipe")).Err == nil {
		t.Fatal("destructive operation accepted")
	}
	os.WriteFile(path, []byte("tampered"), 0600)
	if _, e = b.Devices(context.Background()); e == nil {
		t.Fatal("tampered executable ran")
	}
	b.Stop()
	if b.Read(context.Background(), "ABC", policy.Properties).Err == nil {
		t.Fatal("stopped broker ran")
	}
	if _, e = Digest(t.TempDir()); e == nil {
		t.Fatal("directory accepted")
	}
}

func TestWindowsADBRequiredRuntimePins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "adb.exe")
	pins := RequiredRuntimePins(path, strings.ToUpper(WindowsADBReviewedSHA256))
	if len(pins) != 2 || pins[0].Path != filepath.Join(filepath.Dir(path), "AdbWinApi.dll") ||
		pins[1].Path != filepath.Join(filepath.Dir(path), "AdbWinUsbApi.dll") ||
		pins[0].SHA256 != "ed20abfb8b423029a2278d3947c1a1235774afd1b0e0e08405591e6f1d237a49" ||
		pins[1].SHA256 != "ac658211ac7991ce581f4f2efff86358abdca8eb1bc0f38d7686cbf4215f7c1f" {
		t.Fatalf("unexpected official Windows ADB runtime pins: %+v", pins)
	}
	if RequiredRuntimePins("adb.exe", WindowsADBReviewedSHA256) != nil ||
		RequiredRuntimePins(path, strings.Repeat("0", 64)) != nil {
		t.Fatal("assigned the official closure to a relative or unrecognized executable")
	}
}

func TestBrokerStopsWhenRuntimeLibraryIsMissingOrModified(t *testing.T) {
	for _, test := range []struct {
		name   string
		remove bool
		binary bool
	}{
		{name: "missing", remove: true},
		{name: "modified APK path", binary: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			executable, library := filepath.Join(dir, "adb.exe"), filepath.Join(dir, "AdbWinApi.dll")
			write := func(path, contents string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			const original = "fixture runtime data"
			write(executable, "an inert file that must not execute")
			write(library, original)
			executableHash, err := Digest(executable)
			if err != nil {
				t.Fatal(err)
			}
			libraryHash, err := Digest(library)
			if err != nil {
				t.Fatal(err)
			}
			b, err := New(executable, executableHash)
			if err != nil {
				t.Fatal(err)
			}
			b.runtime = []RuntimePin{{Path: library, SHA256: libraryHash}}
			if err := b.verify(t.Context()); err != nil {
				t.Fatal(err)
			}
			if test.remove {
				if err := os.Remove(library); err != nil {
					t.Fatal(err)
				}
			} else {
				write(library, "changed runtime data")
			}

			if test.binary {
				err = b.ReadAPK(t.Context(), "ABC", "/data/app/base.apk").Err
			} else {
				_, err = b.Devices(t.Context())
			}
			if err == nil || !strings.Contains(err.Error(), "AdbWinApi.dll") {
				t.Fatalf("runtime library did not block ADB before execution: %v", err)
			}
			write(library, original)
			if _, err := b.Devices(t.Context()); err == nil || err.Error() != "acquisition stopped" {
				t.Fatalf("restoring the bytes resumed a stopped broker: %v", err)
			}
		})
	}
}
