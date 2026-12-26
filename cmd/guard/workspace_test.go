package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestCLIWorkspaceInitializationNeverResetsExistingFiles(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "owner workspace")
	invoke := func(success bool) []byte {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, self, "-command", "init-workspace", "-workspace", root)
		cmd.Env = append(os.Environ(), "GUARD_ROTATION_CLI_FIXTURE=1")
		out, err := cmd.CombinedOutput()
		if (err == nil) != success {
			t.Fatalf("unexpected init result: %v %s", err, out)
		}
		return out
	}
	configPath := filepath.Join(root, "config.json")
	if out := invoke(true); string(bytes.TrimSpace(out)) != configPath {
		t.Fatalf("launcher path mismatch: %s", out)
	}
	before, _ := os.ReadFile(configPath)
	marker := configPath + ".integrity-blocked"
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	invoke(true)
	after, _ := os.ReadFile(configPath)
	if !bytes.Equal(before, after) {
		t.Fatal("existing baseline changed")
	}
	// Removing a configuration must not silently erase a persistent stop decision.
	if err := os.Remove(configPath); err != nil {
		t.Fatal(err)
	}
	invoke(false)
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("stop marker was lost")
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatal("orphan workspace was reset")
	}
}
