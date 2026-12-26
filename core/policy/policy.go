// Package policy owns the non-overridable device operation allowlist.
package policy

import (
	"errors"
	"regexp"
)

var serialPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// Operation identifies an exact reviewed command; callers cannot supply shell text.
type Operation string

const (
	Properties     Operation = "properties"
	Packages       Operation = "packages"
	Permissions    Operation = "permissions"
	Accessibility  Operation = "accessibility"
	Administrators Operation = "administrators"
	VPN            Operation = "vpn"
	Network        Operation = "network"
	Security       Operation = "security"
)

// Operations returns a fresh ordered acquisition plan.
func Operations() []Operation {
	return []Operation{Properties, Packages, Permissions, Accessibility, Administrators, VPN, Network, Security}
}

// Args constructs only literal read commands; no passthrough is supported.
func Args(serial string, op Operation) ([]string, error) {
	if !serialPattern.MatchString(serial) {
		return nil, errors.New("invalid device identifier")
	}
	var command []string
	switch op {
	case Properties:
		command = []string{"getprop"}
	case Packages:
		command = []string{"pm", "list", "packages", "-f", "-i", "-U"}
	case Permissions:
		command = []string{"dumpsys", "package"}
	case Accessibility:
		command = []string{"settings", "get", "secure", "enabled_accessibility_services"}
	case Administrators:
		command = []string{"dumpsys", "device_policy"}
	case VPN:
		command = []string{"dumpsys", "vpn_management"}
	case Network:
		command = []string{"dumpsys", "connectivity"}
	case Security:
		command = []string{"settings", "get", "global", "adb_enabled"}
	default:
		return nil, errors.New("device operation blocked by immutable policy")
	}
	return append([]string{"-s", serial, "shell"}, command...), nil
}
