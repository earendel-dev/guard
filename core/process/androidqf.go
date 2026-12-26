package process

import (
	"context"
	"errors"
	"fmt"
	"runtime"

	"github.com/earendel-dev/guard/core/policy"
)

const AndroidQFVersion = "1.8.3"
const AndroidQFSHA256 = "59e6071fd41c4cee71f31f9a179ac3ebf9e783cece8422d89a73452335369ebe"

var errAndroidQFIncompleteRead = errors.New("the selected phone did not return a complete read")

// AndroidQFPackageGaps describes incomplete inventory reads without retaining identifiers.
type AndroidQFPackageGaps struct {
	OwnerOnly             bool `json:"owner_only,omitempty"`
	Fallback              bool `json:"used_fallback_inventory"`
	MissingPaths          int  `json:"missing_path_queries"`
	MissingClassification int  `json:"missing_classification_queries"`
	OutsideInstalled      int  `json:"without_paths_outside_installed_list,omitempty"`
}

func (gap *AndroidQFPackageGaps) Error() string {
	return fmt.Sprintf("package inventory fallback: %t, incomplete path queries: %d, incomplete classification queries: %d",
		gap.Fallback, gap.MissingPaths, gap.MissingClassification)
}

func (gap *AndroidQFPackageGaps) Unwrap() error { return errAndroidQFIncompleteRead }

// AndroidQFFileScope accounts for the stock path-only fallback over reviewed folders.
type AndroidQFFileScope struct {
	AvailableRoots   []string `json:"available_roots,omitempty"`
	EmptyRoots       []string `json:"empty_roots,omitempty"`
	AbsentRoots      []string `json:"absent_roots,omitempty"`
	PartialRoots     []string `json:"partial_roots,omitempty"`
	UnavailableRoots []string `json:"unavailable_roots,omitempty"`
	Paths            int      `json:"paths"`
}

func (scope *AndroidQFFileScope) Error() string {
	return fmt.Sprintf("file paths: %d from %d folders; %d empty, %d absent, %d incomplete and %d unavailable",
		scope.Paths, len(scope.AvailableRoots), len(scope.EmptyRoots), len(scope.AbsentRoots), len(scope.PartialRoots), len(scope.UnavailableRoots))
}

func (scope *AndroidQFFileScope) Unwrap() error { return errAndroidQFIncompleteRead }

func (scope *AndroidQFFileScope) complete() bool {
	return len(scope.PartialRoots) == 0 && len(scope.UnavailableRoots) == 0 &&
		len(scope.AvailableRoots)+len(scope.EmptyRoots)+len(scope.AbsentRoots) == len(policy.AndroidQFFileRoots())
}

const AndroidQFDumpLimit = 128 << 20

type AndroidQFCoverage struct {
	Truncated   bool
	Diagnostics bool
	TimedOut    bool
	FileScope   *AndroidQFFileScope
	PackageGaps *AndroidQFPackageGaps
}

func AndroidQFSupported() bool { return runtime.GOOS == "linux" && runtime.GOARCH == "amd64" }

// AndroidQFModule identifies an original module with an explicit read profile.
type AndroidQFModule string

const (
	AndroidQFProperties  AndroidQFModule = "getprop"
	AndroidQFSettings    AndroidQFModule = "settings"
	AndroidQFProcesses   AndroidQFModule = "processes"
	AndroidQFServices    AndroidQFModule = "services"
	AndroidQFSELinux     AndroidQFModule = "selinux"
	AndroidQFMounts      AndroidQFModule = "mounts"
	AndroidQFRoot        AndroidQFModule = "root_binaries"
	AndroidQFLogcat      AndroidQFModule = "logcat"
	AndroidQFPackages    AndroidQFModule = "packages"
	AndroidQFDumpsys     AndroidQFModule = "dumpsys"
	AndroidQFEnvironment AndroidQFModule = "environment"
	AndroidQFFiles       AndroidQFModule = "files"
)

type androidQFRead struct {
	op   policy.Operation
	file string
}

// CaptureAndroidQFModule runs one original module against its fixed read
// profile. The caller takes ownership of the returned capture.
func CaptureAndroidQFModule(ctx context.Context, profile SandboxConfig, vendor, python, pythonHash string, module AndroidQFModule, read func(context.Context, policy.Operation) Result) (string, func(), error) {
	return CaptureAndroidQFModuleWithCoverage(ctx, profile, vendor, python, pythonHash, module, read, nil)
}

// CaptureAndroidQFModuleWithCoverage also records scope for completed modules.
func CaptureAndroidQFModuleWithCoverage(ctx context.Context, profile SandboxConfig, vendor, python, pythonHash string, module AndroidQFModule, read func(context.Context, policy.Operation) Result, coverage *AndroidQFCoverage) (string, func(), error) {
	if coverage == nil {
		coverage = &AndroidQFCoverage{}
	} else {
		*coverage = AndroidQFCoverage{}
	}
	if !AndroidQFSupported() {
		return "", nil, errors.New("the reviewed AndroidQF sandbox requires Linux amd64")
	}
	var plan []androidQFRead
	switch module {
	case AndroidQFProperties:
		plan = []androidQFRead{{policy.Properties, "getprop.txt"}}
	case AndroidQFSettings:
		plan = []androidQFRead{
			{"settings-system", "settings_system.txt"},
			{"settings-secure", "settings_secure.txt"},
			{"settings-global", "settings_global.txt"},
		}
	case AndroidQFProcesses:
		plan = []androidQFRead{{"processes", "processes.txt"}}
	case AndroidQFServices:
		plan = []androidQFRead{{policy.AndroidQFServices, "services.txt"}}
	case AndroidQFSELinux:
		plan = []androidQFRead{{policy.AndroidQFSELinux, "selinux.txt"}}
	case AndroidQFMounts:
		plan = []androidQFRead{{policy.AndroidQFMounts, ""}, {policy.AndroidQFProcMounts, "mounts.json"}}
	case AndroidQFRoot:
		for _, operation := range policy.AndroidQFRootBinaryOperations() {
			plan = append(plan, androidQFRead{op: operation})
		}
		plan[len(plan)-1].file = "root_binaries.json"
	case AndroidQFLogcat:
		plan = []androidQFRead{{policy.AndroidQFLogcat, "logcat.txt"}, {policy.AndroidQFLogcatOld, "logcat_old.txt"}}
	case AndroidQFPackages:
		plan = []androidQFRead{{file: "packages.json"}}
	case AndroidQFDumpsys:
		plan = []androidQFRead{{policy.AndroidQFDumpsys, "dumpsys.txt"}}
	case AndroidQFEnvironment:
		plan = []androidQFRead{{policy.AndroidQFEnvironment, ""}, {policy.AndroidQFEnvironment, "env.txt"}}
	case AndroidQFFiles:
		for _, root := range policy.AndroidQFFileRoots() {
			plan = append(plan, androidQFRead{op: policy.AndroidQFFileRead(root)})
		}
		plan[len(plan)-1].file = "files.json"
	default:
		return "", nil, errors.New("unreviewed AndroidQF module")
	}
	return captureAndroidQFModule(ctx, profile, vendor, python, pythonHash, module, plan, read, coverage)
}
