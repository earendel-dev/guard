package policy

import (
	"errors"
)

// ExtendedOperations is the versioned, opt-in Android read profile. The basic
// eight-operation plan remains available to existing callers.
func ExtendedOperations() []Operation {
	return []Operation{"settings-global", "settings-secure", "settings-system", "processes", "logcat", "logcat-crash"}
}

func ExtendedArgs(serial string, op Operation) ([]string, error) {
	if !serialPattern.MatchString(serial) {
		return nil, errors.New("invalid device identifier")
	}
	commands := map[Operation][]string{
		"settings-global": {"settings", "list", "global"},
		"settings-secure": {"settings", "list", "secure"},
		"settings-system": {"settings", "list", "system"},
		"processes":       {"ps", "-A", "-o", "USER,PID,PPID,NAME"},
		"logcat":          {"logcat", "-d", "-b", "main", "-b", "system", "-v", "threadtime", "-t", "10000"},
		"logcat-crash":    {"logcat", "-d", "-b", "crash", "-v", "threadtime", "-t", "10000"},
	}
	command, ok := commands[op]
	if !ok {
		return nil, errors.New("extended device operation blocked")
	}
	return append([]string{"-s", serial, "shell"}, command...), nil
}
