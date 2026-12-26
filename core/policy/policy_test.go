package policy

import (
	"slices"
	"strings"
	"testing"
)

func TestAndroidQFDiagnosticCommandsAreFixed(t *testing.T) {
	expected := map[Operation][]string{
		AndroidQFServices: {"service", "list"}, AndroidQFSELinux: {"getenforce"},
		AndroidQFMounts: {"mount"}, AndroidQFProcMounts: {"cat", "/proc/mounts"},
		AndroidQFDumpsys: {"dumpsys"}, AndroidQFEnvironment: {"env"},
		AndroidQFLogcat: {"logcat", "-d", "-b", "all", `"*:V"`}, AndroidQFLogcatOld: {"logcat", "-L", "-b", "all", `"*:V"`},
	}
	for op, command := range expected {
		got, err := AndroidQFMetadataArgs("FIXTURE", op)
		if err != nil || !slices.Equal(got, append([]string{"-s", "FIXTURE", "shell"}, command...)) {
			t.Fatalf("unexpected command for %s: %v, %v", op, got, err)
		}
	}
	if args, err := AndroidQFMetadataArgs("FIXTURE", "androidqf-root-su"); err != nil ||
		!slices.Equal(args, []string{"-s", "FIXTURE", "shell", "which", "-a", "su"}) {
		t.Fatalf("unexpected root lookup: %v %v", args, err)
	}
	if args, err := AndroidQFMetadataArgs("FIXTURE", AndroidQFFileRead("apex")); err != nil ||
		!slices.Equal(args, []string{"-s", "FIXTURE", "shell", "find", "'/apex/'", "-type", "f"}) {
		t.Fatalf("unexpected system folder listing: %v %v", args, err)
	}
	if args, err := AndroidQFMetadataArgs("FIXTURE", AndroidQFFileRead("data/local/tmp")); err != nil ||
		!slices.Equal(args, []string{"-s", "FIXTURE", "shell", "find", "'/data/local/tmp/'", "-type", "f"}) {
		t.Fatalf("unexpected debugging folder listing: %v %v", args, err)
	}
	for _, root := range []string{"/", "data", "data/local", "data/local/tmp/other", "sdcard", "system/../data", "system;id", "system/"} {
		if _, err := AndroidQFMetadataArgs("FIXTURE", AndroidQFFileRead(root)); err == nil {
			t.Fatalf("unreviewed folder accepted: %q", root)
		}
	}
	for _, op := range []Operation{"mount -o rw", "setenforce 0", "service call", "cat /data/system/packages.xml", "shell", "push", "androidqf-root-su;id", "androidqf-root-/system/bin/su", "logcat -c", "logcat -f", "env -i cmd"} {
		if _, err := AndroidQFMetadataArgs("FIXTURE", op); err == nil {
			t.Fatalf("unexpected diagnostic command accepted: %q", op)
		}
	}
	if _, err := AndroidQFMetadataArgs("-s", AndroidQFMounts); err == nil {
		t.Fatal("invalid serial accepted")
	}
}

// TestAllOperations proves every permitted operation maps only to a literal read.
func TestAllOperations(t *testing.T) {
	for _, op := range Operations() {
		args, e := Args("ABC-123:5555", op)
		if e != nil {
			t.Fatal(e)
		}
		if args[0] != "-s" || args[2] != "shell" {
			t.Fatal(args)
		}
		for _, arg := range args {
			if strings.ContainsAny(arg, ";&|\n`$><") {
				t.Fatalf("shell metacharacter: %q", arg)
			}
		}
	}
}

// TestDestructiveOperations checks the deny-by-default boundary across hostile names.
func TestDestructiveOperations(t *testing.T) {
	for _, op := range []Operation{"", "wipe", "reboot", "root", "uninstall", "install", "shell", "getprop; rm -rf /", "settings put", "push", "pull", "backup", "bugreport", "format", "flash", "unlock"} {
		if _, e := Args("ABC", op); e == nil {
			t.Fatalf("accepted %q", op)
		}
	}
}

// TestInvalidSerial prevents selector and shell injection before process creation.
func TestInvalidSerial(t *testing.T) {
	for _, s := range []string{"", "-s", "a b", "a;rm", "a\nroot", "$(id)", strings.Repeat("a", 129)} {
		if _, e := Args(s, Properties); e == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}

// FuzzPolicy keeps arbitrary caller-controlled operation strings fail-closed.
func FuzzPolicy(f *testing.F) {
	f.Add("ABC", "wipe")
	f.Add("ABC", "properties")
	f.Fuzz(func(t *testing.T, s, op string) {
		args, e := Args(s, Operation(op))
		if e == nil {
			known := false
			for _, allowed := range Operations() {
				if string(allowed) == op {
					known = true
				}
			}
			if !known || len(args) < 4 {
				t.Fatal("policy bypass")
			}
		}
	})
}
