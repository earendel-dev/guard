package policy

import (
	"errors"
	"strings"
)

const (
	AndroidQFServices          Operation = "androidqf-services"
	AndroidQFSELinux           Operation = "androidqf-selinux"
	AndroidQFMounts            Operation = "androidqf-mounts"
	AndroidQFProcMounts        Operation = "androidqf-proc-mounts"
	AndroidQFDumpsys           Operation = "androidqf-dumpsys"
	AndroidQFEnvironment       Operation = "androidqf-environment"
	AndroidQFLogcat            Operation = "androidqf-logcat"
	AndroidQFLogcatOld         Operation = "androidqf-logcat-old"
	AndroidQFPackageList       Operation = "androidqf-packages-list"
	AndroidQFPackageUIDs       Operation = "androidqf-packages-uids"
	AndroidQFPackageOwner      Operation = "androidqf-packages-owner"
	AndroidQFPackageDisabled   Operation = "androidqf-packages-disabled"
	AndroidQFPackageSystem     Operation = "androidqf-packages-system"
	AndroidQFPackageThirdParty Operation = "androidqf-packages-third-party"
)

const androidQFPackagePathPrefix = "androidqf-package-path:"

const androidQFFileRootPrefix = "androidqf-files-"

// AndroidQFFileRoots is the reviewed subset of the stock file inventory.
func AndroidQFFileRoots() []string {
	return []string{"system", "system_ext", "vendor", "cust", "product", "apex", "data/local/tmp"}
}

func AndroidQFFileRoot(operation Operation) (string, bool) {
	if name, ok := strings.CutPrefix(string(operation), androidQFFileRootPrefix); ok {
		for _, root := range AndroidQFFileRoots() {
			if name == root {
				return "/" + root + "/", true
			}
		}
	}
	return "", false
}

func AndroidQFFileRead(root string) Operation { return Operation(androidQFFileRootPrefix + root) }

func AndroidQFPackagePath(name string) (Operation, bool) {
	return Operation(androidQFPackagePathPrefix + name), ValidPackageID(name)
}

func AndroidQFPackagePathName(operation Operation) (string, bool) {
	name, prefixed := strings.CutPrefix(string(operation), androidQFPackagePathPrefix)
	return name, prefixed && ValidPackageID(name)
}

// AndroidQFPackageRead identifies package operations whose stdout may be empty.
func AndroidQFPackageRead(operation Operation) bool {
	switch operation {
	case AndroidQFPackageList, AndroidQFPackageUIDs, AndroidQFPackageOwner,
		AndroidQFPackageDisabled, AndroidQFPackageSystem, AndroidQFPackageThirdParty:
		return true
	default:
		_, ok := AndroidQFPackagePathName(operation)
		return ok
	}
}

var androidQFRootNames = [...]string{
	"su", "busybox", "supersu", "Superuser.apk", "KingoUser.apk", "SuperSu.apk",
	"magisk", "magiskhide", "magiskinit", "magiskpolicy",
}

const androidQFRootPrefix = "androidqf-root-"

// AndroidQFRootBinaryOperations returns the reviewed order of shell PATH lookups.
func AndroidQFRootBinaryOperations() []Operation {
	operations := make([]Operation, 0, len(androidQFRootNames))
	for _, name := range androidQFRootNames {
		operations = append(operations, Operation(androidQFRootPrefix+name))
	}
	return operations
}

func AndroidQFRootBinaryName(operation Operation) (string, bool) {
	name, prefixed := strings.CutPrefix(string(operation), androidQFRootPrefix)
	if prefixed {
		for _, allowed := range androidQFRootNames {
			if name == allowed {
				return name, true
			}
		}
	}
	return "", false
}

// AndroidQFMetadataArgs is the fixed diagnostic read profile for the reviewed vendor modules.
func AndroidQFMetadataArgs(serial string, operation Operation) ([]string, error) {
	if !serialPattern.MatchString(serial) {
		return nil, errors.New("invalid device identifier")
	}
	var args []string
	switch operation {
	case AndroidQFServices:
		args = []string{"service", "list"}
	case AndroidQFSELinux:
		args = []string{"getenforce"}
	case AndroidQFMounts:
		args = []string{"mount"}
	case AndroidQFProcMounts:
		args = []string{"cat", "/proc/mounts"}
	case AndroidQFDumpsys:
		args = []string{"dumpsys"}
	case AndroidQFEnvironment:
		args = []string{"env"}
	case AndroidQFLogcat:
		args = []string{"logcat", "-d", "-b", "all", `"*:V"`}
	case AndroidQFLogcatOld:
		args = []string{"logcat", "-L", "-b", "all", `"*:V"`}
	case AndroidQFPackageList:
		args = []string{"pm", "list", "packages", "-U", "-u", "-i"}
	case AndroidQFPackageUIDs:
		args = []string{"pm", "list", "packages", "-U", "-u"}
	case AndroidQFPackageOwner:
		args = []string{"pm", "list", "packages", "-U", "-u", "-i", "--user", "0"}
	case AndroidQFPackageDisabled:
		args = []string{"pm", "list", "packages", "-d"}
	case AndroidQFPackageSystem:
		args = []string{"pm", "list", "packages", "-s"}
	case AndroidQFPackageThirdParty:
		args = []string{"pm", "list", "packages", "-3"}
	default:
		if name, ok := AndroidQFPackagePathName(operation); ok {
			return PackagePathsArgs(serial, name)
		}
		if root, ok := AndroidQFFileRoot(operation); ok {
			args = []string{"find", "'" + root + "'", "-type", "f"}
			break
		}
		name, ok := AndroidQFRootBinaryName(operation)
		if !ok {
			return nil, errors.New("AndroidQF diagnostic operation blocked")
		}
		args = []string{"which", "-a", name}
	}
	return append([]string{"-s", serial, "shell"}, args...), nil
}
