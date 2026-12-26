//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestCLITerminationFinalizesPartialAPKCase(t *testing.T) {
	root := t.TempDir()
	adb := filepath.Join(root, "adb-fixture")
	script := `#!/bin/sh
case "$*" in
 "devices -l") printf 'List of devices attached\nFIXTURE device\n';;
 *"pm list packages"*) printf 'package:com.example\n';;
 *"pm path com.example"*) printf 'package:/data/app/com.example/base.apk\n';;
 *"exec-out dd "*)
   printf 'PK\003\004prefix'
   printf ready > "$GUARD_SIGNAL_READY"
   while :; do :; done;;
 *) printf 'synthetic metadata\n';;
esac
`
	if err := os.WriteFile(adb, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	hash, err := broker.Digest(adb)
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(root, "config.json")
	cases, keys := filepath.Join(root, "cases"), filepath.Join(root, "keys")
	data, _ := json.Marshal(map[string]string{"adb": adb, "adb_sha256": hash, "evidence_root": cases, "key_root": keys})
	if err := os.WriteFile(config, data, 0600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(root, "ready")
	command := exec.Command(self, "-command", "acquire", "-config", config, "-serial", "FIXTURE", "-consent-readonly", "-consent-extended", "-consent-apks")
	command.Env = append(os.Environ(), "GUARD_ROTATION_CLI_FIXTURE=1", "GUARD_SIGNAL_READY="+ready)
	var output, diagnostics bytes.Buffer
	command.Stdout, command.Stderr = &output, &diagnostics
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer command.Process.Kill()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fixture APK read was never reached")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal("CLI failed to finalize cancelled case", err, diagnostics.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("CLI failed to finish cancellation")
	}
	var report model.Report
	if json.Unmarshal(output.Bytes(), &report) != nil || report.CaseID == "" || report.Conclusion != "INCONCLUSIVE" {
		t.Fatal("missing partial report", output.String())
	}
	if _, err := vault.Verify(filepath.Join(cases, report.CaseID)); err != nil {
		t.Fatal(err)
	}
	opened, err := vault.Open(filepath.Join(cases, report.CaseID), filepath.Join(keys, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := opened.ReadVerified("apk.0001.apk")
	if err != nil || !bytes.Equal(prefix, []byte{'P', 'K', 3, 4, 'p', 'r', 'e', 'f', 'i', 'x'}) {
		t.Fatal("interrupted APK bytes lost", err)
	}
}
