package engines

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestNoDestructiveArguments protects the fixed external-engine command boundary.
func TestNoDestructiveArguments(t *testing.T) {
	root := t.TempDir()
	for _, kind := range []string{"yara", "clamav", "mvt-androidqf", "mvt-ios-backup"} {
		args, e := Arguments(kind, filepath.Join(root, "rules"), filepath.Join(root, "input"), filepath.Join(root, "output"))
		if e != nil {
			t.Fatal(e)
		}
		joined := strings.Join(args, " ")
		for _, forbidden := range []string{"--remove", "--move", "--copy", "download-iocs", "check-adb", "shell", "install"} {
			if strings.Contains(joined, forbidden) {
				t.Fatalf("unsafe arguments: %s", joined)
			}
		}
	}
	if _, e := Arguments("androidqf", "/rules", "/input", "/output"); e == nil {
		t.Fatal("unreviewed live acquisition exposed")
	}
	if _, e := Arguments("yara", "relative", "relative", ""); e == nil {
		t.Fatal("relative paths accepted")
	}
}
