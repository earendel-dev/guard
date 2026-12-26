package policy

import (
	"strings"
	"testing"
)

func TestExtendedReadPolicy(t *testing.T) {
	for _, op := range ExtendedOperations() {
		args, err := ExtendedArgs("FIXTURE", op)
		if err != nil || len(args) < 4 || args[2] != "shell" {
			t.Fatal(args, err)
		}
		for _, arg := range args {
			if strings.ContainsAny(arg, ";&|\n`$><") {
				t.Fatal(args)
			}
		}
	}
	for _, op := range []Operation{"root", "push", "bugreport", "settings put", "logcat -c", "shell", "processes;reboot"} {
		if _, err := ExtendedArgs("FIXTURE", op); err == nil {
			t.Fatal("accepted", op)
		}
	}
	if _, err := ExtendedArgs("bad;id", "processes"); err == nil {
		t.Fatal("accepted hostile serial")
	}
}
