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
)

func TestCLIBackupPreserveRestoreAndExplicitConsent(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "operator.json")
	keys := filepath.Join(dir, "keys")
	raw, _ := json.Marshal(map[string]string{"evidence_root": filepath.Join(dir, "cases"), "key_root": keys})
	if err := os.WriteFile(config, raw, 0600); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "saved.ab")
	data := []byte("synthetic Android opaque encrypted backup")
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	invoke := func(success bool, args ...string) []byte {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, self, args...)
		cmd.Env = append(os.Environ(), "GUARD_ROTATION_CLI_FIXTURE=1")
		out, e := cmd.CombinedOutput()
		if (e == nil) != success {
			t.Fatalf("backup CLI mismatch: %v %s", e, out)
		}
		return out
	}
	args := []string{"-command", "preserve-backup", "-config", config, "-input", source, "-backup-kind", "ANDROID_BACKUP"}
	invoke(false, args...)
	out := invoke(true, append(args, "-consent-analysis")...)
	var result struct {
		CasePath string `json:"case_path"`
		Report   struct {
			CaseID     string `json:"case_id"`
			Conclusion string `json:"conclusion"`
		} `json:"report"`
	}
	if json.Unmarshal(out, &result) != nil || result.Report.Conclusion != "INCONCLUSIVE" || result.CasePath == "" {
		t.Fatal("missing preservation receipt")
	}
	dest := filepath.Join(dir, "restored")
	args = []string{"-command", "restore-backup", "-case", result.CasePath, "-key", filepath.Join(keys, result.Report.CaseID+".key"), "-output", dest}
	invoke(false, args...)
	out = invoke(true, append(args, "-consent-plaintext-export")...)
	if !bytes.Contains(out, []byte(`"COMPLETE"`)) {
		t.Fatal("missing recovery receipt")
	}
	restored, err := os.ReadFile(filepath.Join(dest, "original-backup.bin"))
	if err != nil || !bytes.Equal(restored, data) {
		t.Fatal("CLI original changed", err)
	}
	invoke(false, append(args, "-consent-plaintext-export")...)
}
