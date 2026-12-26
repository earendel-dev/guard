//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/vault"
)

func TestCLIVerifiedCaseCopy(t *testing.T) {
	t.Setenv("GUARD_VOLATILE_SESSION", "")
	t.Setenv("PRESSGUARD_VOLATILE_SESSION", "")
	root := t.TempDir()
	keys := filepath.Join(root, "source-keys")
	v, err := vault.New(filepath.Join(root, "source-cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"report.json", "audit.json"} {
		if err = v.Put(name, []byte("synthetic "+name)); err != nil {
			t.Fatal(err)
		}
	}
	manifest, err := v.Finalize()
	if err != nil {
		t.Fatal(err)
	}
	other, err := vault.New(filepath.Join(root, "source-cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	caseTarget, keyTarget := filepath.Join(root, "case-target"), filepath.Join(root, "key-target")
	for _, target := range []string{caseTarget, keyTarget} {
		if err = os.Mkdir(target, 0700); err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	invoke := func(success bool, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, self, args...)
		cmd.Env = append(os.Environ(), "GUARD_ROTATION_CLI_FIXTURE=1")
		out, err := cmd.CombinedOutput()
		if (err == nil) != success {
			t.Fatalf("case copy CLI: %v: %s", err, out)
		}
		return out
	}
	key := filepath.Join(keys, v.ID+".key")
	save := []string{"-command", "save-case-copy", "-case", v.Root, "-case-destination", caseTarget, "-key-destination", keyTarget, "-key", key}
	invoke(false, save...)
	invoke(false, append(save, "-key-destination", caseTarget, "-consent-key-backup")...)
	invoke(false, append(save, "-key", filepath.Join(keys, other.ID+".key"), "-consent-key-backup")...)
	t.Setenv("GUARD_VOLATILE_SESSION", "1")
	invoke(false, append(save, "-consent-key-backup")...)
	t.Setenv("GUARD_VOLATILE_SESSION", "")
	for _, target := range []string{caseTarget, keyTarget} {
		files, err := os.ReadDir(target)
		if err != nil || len(files) != 0 {
			t.Fatalf("rejected saves wrote destination files: %v", err)
		}
	}

	var receipt vault.CaseCopyReceipt
	out := invoke(true, append(save, "-consent-key-backup")...)
	if err = json.Unmarshal(out, &receipt); err != nil || receipt.Status != "COMPLETE" || receipt.Artifacts != 2 || receipt.Signature != manifest.Signature {
		t.Fatalf("invalid copy receipt: %v: %s", err, out)
	}
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	savedCase := filepath.Join(receipt.CaseDirectory, "case")
	for _, name := range []string{"manifest.json", "report.json.sealed", "audit.json.sealed"} {
		if !bytes.Equal(read(filepath.Join(v.Root, name)), read(filepath.Join(savedCase, name))) {
			t.Fatalf("case member %s differs from the original", name)
		}
	}
	savedKey := filepath.Join(receipt.KeyDirectory, v.ID+".key")
	if !bytes.Equal(read(key), read(savedKey)) {
		t.Fatal("saved key differs from the original")
	}
	storedReceipt := read(filepath.Join(receipt.CaseDirectory, "copy-receipt.json"))
	if bytes.Contains(storedReceipt, read(key)) || bytes.Contains(storedReceipt, []byte(receipt.KeyDirectory)) {
		t.Fatal("case receipt includes the owner key or its location")
	}
	verify := []string{"-command", "verify-case-copy", "-case", receipt.CaseDirectory, "-key-destination", receipt.KeyDirectory}
	invoke(true, verify...)
	extra := filepath.Join(savedCase, "extra")
	if err = os.WriteFile(extra, nil, 0600); err != nil {
		t.Fatal(err)
	}
	invoke(false, verify...)
	if err = os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	savedArtifact := filepath.Join(savedCase, "report.json.sealed")
	if err = os.WriteFile(savedArtifact, []byte("changed ciphertext"), 0600); err != nil {
		t.Fatal(err)
	}
	invoke(false, verify...)
	if _, err = vault.Verify(v.Root); err != nil {
		t.Fatalf("source case failed verification after copying: %v", err)
	}
}
