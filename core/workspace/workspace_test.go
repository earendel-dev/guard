package workspace_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/investigation"
	"github.com/earendel-dev/guard/core/vault"
	"github.com/earendel-dev/guard/core/workspace"
)

func TestRenamedDefaultRetainsLegacyWorkspaceAndStopState(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("Windows/Linux configuration paths")
	}
	base := t.TempDir()
	t.Setenv("APPDATA", base)
	t.Setenv("XDG_CONFIG_HOME", base)
	current := filepath.Join(base, "guard", "Development")
	legacy := filepath.Join(base, "PressGuard", "Development")
	if got, err := workspace.DefaultRoot(); err != nil || got != current {
		t.Fatalf("fresh default: %q %v", got, err)
	}
	path, _, err := workspace.Init(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path+".integrity-blocked", []byte("retained stop"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := workspace.DefaultRoot(); err != nil || got != legacy {
		t.Fatalf("legacy default: %q %v", got, err)
	}
	if _, created, err := workspace.Init(legacy); err != nil || created {
		t.Fatal("legacy configuration was not reused", err)
	}
	if err = os.MkdirAll(current, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = workspace.DefaultRoot(); err == nil {
		t.Fatal("ambiguous workspaces silently selected")
	}
	if raw, err := os.ReadFile(path + ".integrity-blocked"); err != nil || string(raw) != "retained stop" {
		t.Fatal("legacy stop state changed", err)
	}
}

func TestStorageWorkspacePreservesOriginalAndReusesStopState(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private workspace")
	path, created, err := workspace.Init(root)
	if err != nil || !created {
		t.Fatalf("initialization: %v", err)
	}
	raw, _ := os.ReadFile(path)
	var config investigation.Config
	if err = json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	config.ConfigPath = path
	config.ConfigSHA256, _ = broker.Digest(path)
	service := investigation.New(config)
	if service.State()["workspace_mode"] != "STORAGE_ONLY" {
		t.Fatal("storage scope missing")
	}
	readiness, err := service.Readiness(context.Background())
	if err != nil || readiness.Executed {
		t.Fatalf("readiness: %v", err)
	}
	for _, row := range readiness.Engines {
		if row.State == "FILES_VERIFIED" {
			t.Fatal("an unenrolled engine was declared ready")
		}
	}
	if _, err = service.Devices(context.Background()); err == nil {
		t.Fatal("workspace automatically enrolled ADB")
	}
	source := filepath.Join(t.TempDir(), "inert-original.bin")
	original := []byte("synthetic opaque original; no phone or analyzer")
	if err = os.WriteFile(source, original, 0600); err != nil {
		t.Fatal(err)
	}
	casePath, err := service.PreserveBackup(context.Background(), source, "OPAQUE_BACKUP", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = vault.Verify(casePath); err != nil {
		t.Fatal(err)
	}
	keys, _ := filepath.Glob(filepath.Join(config.KeyRoot, "*.key"))
	if len(keys) != 1 {
		t.Fatalf("unexpected owner key count: %d", len(keys))
	}
	destination := filepath.Join(t.TempDir(), "restored")
	if _, err = vault.RestoreBackup(context.Background(), casePath, keys[0], destination, true); err != nil {
		t.Fatal(err)
	}
	restored, _ := os.ReadFile(filepath.Join(destination, "original-backup.bin"))
	if !bytes.Equal(original, restored) {
		t.Fatal("original bytes changed")
	}
	if err = vault.Export(casePath, filepath.Join(t.TempDir(), "complete.zip")); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path+".integrity-blocked", nil, 0600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)
	if reused, created, err := workspace.Init(root); err != nil || created || reused != path {
		t.Fatalf("reuse: %v", err)
	}
	after, _ := os.Stat(path)
	retained, _ := os.ReadFile(path)
	if !bytes.Equal(raw, retained) || !before.ModTime().Equal(after.ModTime()) || investigation.New(config).State()["integrity_blocked"] != true {
		t.Fatal("existing configuration or stop state was reset")
	}
}

func TestWorkspaceRejectsNonemptyMalformedAndLinkedPaths(t *testing.T) {
	for _, name := range []string{"config.json.integrity-blocked", "old-evidence", "config.json"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, name)
			original := []byte("retained invalid state")
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := workspace.Init(root); err == nil {
				t.Fatal("unsafe workspace accepted")
			}
			raw, _ := os.ReadFile(path)
			if !bytes.Equal(raw, original) {
				t.Fatal("existing contents changed")
			}
		})
	}
	if _, _, err := workspace.Init("relative"); err == nil {
		t.Fatal("relative root accepted")
	}
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Log("Windows link fixture unavailable")
			return
		}
		t.Fatal(err)
	}
	if _, _, err := workspace.Init(filepath.Join(link, "child")); err == nil {
		t.Fatal("linked ancestor accepted")
	}
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Fatal("link target modified")
	}
}
