//go:build linux && amd64

package investigation

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func TestAndroidQFCancelPreservesCompletedModule(t *testing.T) {
	vendor := os.Getenv("GUARD_TEST_ANDROIDQF")
	if vendor == "" {
		t.Skip("the pinned vendor binary is required")
	}
	root := t.TempDir()
	adb := filepath.Join(root, "adb")
	if err := os.WriteFile(adb, []byte(`#!/bin/sh
case "$*" in
  "devices -l") printf 'List of devices attached\nFIXTURE\tdevice\n';;
  "-s FIXTURE shell getprop") printf '[ro.product.model]: [Cancellation control]\n';;
  "-s FIXTURE shell settings list system") : > "${0%/*}/settings-started"; exec /bin/sleep 20;;
  *) exit 1;;
esac
`), 0700); err != nil {
		t.Fatal(err)
	}
	digest := func(path string) string {
		value, err := integrity.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	python, err := filepath.EvalSymlinks("/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{
		ADB: adb, ADBSHA256: digest(adb), AndroidQF: vendor, Python: python, PythonSHA256: digest(python),
		PythonSandbox: &process.SandboxConfig{BubblewrapSHA256: digest("/usr/bin/bwrap")},
		EvidenceRoot:  filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"),
	})
	type result struct {
		path string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		path, err := s.CollectAndroidQFMetadata(t.Context(), "FIXTURE", true)
		done <- result{path, err}
	}()
	timeout := time.NewTimer(10 * time.Second)
	defer timeout.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(filepath.Join(root, "settings-started")); err == nil {
			break
		}
		select {
		case <-ticker.C:
		case <-timeout.C:
			t.Fatal("settings never started")
		case r := <-done:
			t.Fatal("collection returned early", r.err)
		}
	}
	s.Cancel()
	var got result
	select {
	case got = <-done:
	case <-timeout.C:
		t.Fatal("cancelled collection did not finish")
	}
	if got.err != nil {
		t.Fatal(got.err)
	}
	if _, err := vault.Verify(got.path); err != nil {
		t.Fatal(err)
	}
	r := s.State()["report"].(*model.Report)
	status := map[string]string{}
	for _, check := range r.Checks {
		status[check.ID] = check.Status
	}
	if status["androidqf-live-getprop"] != "COMPLETED" || status["androidqf-live-settings"] != "CANCELLED" ||
		status["androidqf-live-processes"] != "NOT_RUN" ||
		status["androidqf-live-selinux"] != "NOT_RUN" || status["androidqf-live-services"] != "NOT_RUN" ||
		status["androidqf-live-mounts"] != "NOT_RUN" ||
		status["androidqf-live-root_binaries"] != "NOT_RUN" ||
		status["androidqf-live-logcat"] != "NOT_RUN" ||
		status["androidqf-live-dumpsys"] != "NOT_RUN" || status["androidqf-live-packages"] != "NOT_RUN" ||
		status["androidqf-live-environment"] != "NOT_RUN" || status["androidqf-live-files"] != "NOT_RUN" ||
		status["analysis-after-cancellation"] != "NOT_RUN" || status["mvt"] != "" || status["yara"] != "" ||
		r.Acquisition.Saved.PreservedFiles != 4 {
		t.Fatalf("incorrect cancellation coverage: %+v", status)
	}
}
