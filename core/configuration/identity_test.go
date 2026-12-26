package configuration

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOperatorPathPreservesEnrollmentAndRejectsAmbiguity(t *testing.T) {
	t.Setenv("GUARD_CONFIG", "")
	t.Setenv("PRESSGUARD_CONFIG", "")
	root := t.TempDir()
	current, legacy := filepath.Join(root, "guard.config.json"), filepath.Join(root, "pressguard.config.json")
	check := func(want string, reject bool) {
		t.Helper()
		got, err := OperatorPath(root)
		if (err != nil) != reject || (!reject && got != want) {
			t.Fatalf("configuration selection: %q, %v; want %q, rejected=%v", got, err, want, reject)
		}
	}
	check(current, false)
	if err := os.WriteFile(legacy+".integrity-blocked", []byte("retained stop"), 0600); err != nil {
		t.Fatal(err)
	}
	check(legacy, false)
	if err := os.WriteFile(current, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	check("", true)
	t.Setenv("GUARD_CONFIG", current)
	check(current, false)
	t.Setenv("PRESSGUARD_CONFIG", legacy)
	check("", true)
	t.Setenv("GUARD_CONFIG", "")
	check(legacy, false)
	if raw, err := os.ReadFile(legacy + ".integrity-blocked"); err != nil || string(raw) != "retained stop" {
		t.Fatal("legacy stop state modified", err)
	}
}
