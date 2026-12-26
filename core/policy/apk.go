package policy

import (
	"errors"
	"path"
	"regexp"
	"strings"
)

var packageID = regexp.MustCompile(`^(android|[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+)$`)
var apkPath = regexp.MustCompile(`^/[A-Za-z0-9_./+=@~-]+\.apk$`)
var apexAppRoot = regexp.MustCompile(`^/apex/[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+(@[0-9]+)?/(app|priv-app)/`)

// APKInventoryArgs uses the original package listing without installer or UID flags.
func APKInventoryArgs(serial string) ([]string, error) {
	if !serialPattern.MatchString(serial) {
		return nil, errors.New("invalid device identifier")
	}
	return []string{"-s", serial, "shell", "pm", "list", "packages", "-f"}, nil
}

func PackagePathsArgs(serial, name string) ([]string, error) {
	if !serialPattern.MatchString(serial) || !ValidPackageID(name) {
		return nil, errors.New("invalid package identifier")
	}
	return []string{"-s", serial, "shell", "pm", "path", name}, nil
}

// APKArgs confines remote syntax to a literal bounded read and shell-inert paths.
// Package-reported locations remain untrusted device claims.
func APKArgs(serial, source string) ([]string, error) {
	args, err := APKStreamArgs(serial, source)
	if err != nil {
		return nil, err
	}
	return append(args, "count=513"), nil
}

// APKStreamArgs reads the same allowlisted code path to EOF. The host broker
// supplies a bounded encrypted destination for this exact command.
func APKStreamArgs(serial, source string) ([]string, error) {
	if !serialPattern.MatchString(serial) || len(source) > 1024 || !apkPath.MatchString(source) || path.Clean(source) != source {
		return nil, errors.New("invalid APK path")
	}
	args := []string{"-s", serial, "exec-out", "dd", "if=" + source, "bs=65536"}
	if source == "/system/framework/framework-res.apk" || apexAppRoot.MatchString(source) {
		return args, nil
	}
	for _, root := range []string{"/data/app/", "/data/app-private/", "/system/app/", "/system/priv-app/", "/product/app/", "/product/priv-app/", "/vendor/app/", "/vendor/priv-app/", "/system/vendor/app/", "/system_ext/app/", "/system_ext/priv-app/", "/odm/app/", "/odm/priv-app/"} {
		if strings.HasPrefix(source, root) {
			return args, nil
		}
	}
	return nil, errors.New("APK path outside reviewed code roots")
}

// ValidPackageID validates the package identity shared by acquisition and offline adapters.
func ValidPackageID(name string) bool { return len(name) <= 255 && packageID.MatchString(name) }

var overlayPath = regexp.MustCompile(`^/(product|vendor|system_ext)/overlay/([A-Za-z0-9_][A-Za-z0-9_-]{0,127}/)?[A-Za-z0-9_][A-Za-z0-9_.-]{0,249}\.apk$`)

// OverlayAPKArgs only permits the bounded read when two recorded Package
// Manager responses agree. The unrestricted stream selector stays closed.
func OverlayAPKArgs(serial, listed, source string) ([]string, error) {
	if !serialPattern.MatchString(serial) || source != listed || !overlayPath.MatchString(source) || strings.Contains(source, "..") {
		return nil, errors.New("invalid or inconsistent resource overlay path")
	}
	return []string{"-s", serial, "exec-out", "dd", "if=" + source, "bs=65536", "count=513"}, nil
}
