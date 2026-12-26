package investigation

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/integrity"
)

const adbReviewedNoticeSHA256 = "50ba5419a9e1f9e1236dec2aabb18c0a179d225e29155567c9b0baf2fc94a302"

type ADBRefreshResult struct {
	Status  string `json:"status"`
	Version string `json:"version,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

// RefreshWindowsADB swaps only Guard's reviewed Windows client enrollment.
// The previous client path and any running Windows ADB server are preserved.
func RefreshWindowsADB(parent context.Context, c Config, candidate, root string) (ADBRefreshResult, error) {
	var result ADBRefreshResult
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() == 0 ||
		c.ConfigSHA256 == "" || !filepath.IsAbs(c.ConfigPath) {
		return result, errors.New("Windows ADB refresh requires a persisted unprivileged WSL owner profile")
	}
	if configurationIntegrityBlocked(c) {
		return result, errors.New("owner profile has an integrity stop")
	}
	if resolved, err := filepath.EvalSymlinks(c.ConfigPath); err != nil || resolved != c.ConfigPath {
		return result, errors.New("Windows ADB refresh requires a canonical owner configuration")
	}
	if c.ADB == "" {
		return ADBRefreshResult{Status: "NOT_ENROLLED"}, nil
	}
	if c.ADBSHA256 == broker.LinuxADBReviewedSHA256 {
		if _, err := broker.New(c.ADB, c.ADBSHA256); err != nil {
			return result, err
		}
		return ADBRefreshResult{"UP_TO_DATE", broker.LinuxADBReviewedVersion, c.ADBSHA256}, nil
	}
	version := broker.ReviewedWindowsADBVersion(c.ADB, c.ADBSHA256)
	drive := adbWindowsMount(c.ADB)
	if version == "" || drive == "" {
		return ADBRefreshResult{Status: "NO_REVIEWED_TRANSITION"}, nil
	}
	if _, err := broker.New(c.ADB, c.ADBSHA256); err != nil {
		return result, err
	}
	if version == broker.WindowsADBReviewedVersion {
		return ADBRefreshResult{"UP_TO_DATE", version, broker.WindowsADBReviewedSHA256}, nil
	}
	if version != broker.WindowsADBPreviousVersion || root == "" {
		return ADBRefreshResult{Status: "NO_REVIEWED_TRANSITION"}, nil
	}
	if !filepath.IsAbs(candidate) || adbWindowsMount(root) != drive || !disjointSourceStorage(root, c) {
		return result, errors.New("Windows ADB staging requires an explicit directory on the enrolled Windows drive outside case and key storage")
	}
	info, err := os.Lstat(root)
	if resolved, resolveErr := filepath.EvalSymlinks(root); err != nil || !info.IsDir() || resolveErr != nil || resolved != root {
		return result, errors.New("invalid Windows ADB update directory")
	}
	release, err := configuration.TryMaintenanceLock(filepath.Join(root, "refresh.lock"))
	if err != nil {
		return result, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(parent, time.Minute)
	defer cancel()
	install := filepath.Join(root, "platform-tools-"+broker.WindowsADBReviewedVersion)
	if err := stageWindowsADB(ctx, candidate, install); err != nil {
		return result, err
	}
	path := filepath.Join(install, "adb.exe")
	checked, err := broker.New(path, broker.WindowsADBReviewedSHA256)
	if err != nil {
		return result, err
	}
	if err := checked.VerifyWindowsClientVersion(ctx); err != nil {
		return result, err
	}
	if configurationIntegrityBlocked(c) {
		return result, errors.New("owner profile has an integrity stop")
	}
	if _, err := persistOwnerFields(ctx, c, map[string]any{"adb": path, "adb_sha256": broker.WindowsADBReviewedSHA256}); err != nil {
		return result, err
	}
	return ADBRefreshResult{"UPDATED", broker.WindowsADBReviewedVersion, broker.WindowsADBReviewedSHA256}, nil
}

func adbWindowsMount(path string) string {
	if filepath.Clean(path) != path {
		return ""
	}
	mounted, ok := strings.CutPrefix(path, "/mnt/")
	drive, relative, hasChild := strings.Cut(mounted, "/")
	if !ok || !hasChild || relative == "" || len(drive) != 1 || drive[0] < 'a' || drive[0] > 'z' {
		return ""
	}
	return drive
}

func stageWindowsADB(ctx context.Context, candidate, destination string) error {
	exe := filepath.Join(destination, "adb.exe")
	pins := append([]broker.RuntimePin{{Path: exe, SHA256: broker.WindowsADBReviewedSHA256}},
		broker.RequiredRuntimePins(exe, broker.WindowsADBReviewedSHA256)...)
	pins = append(pins, broker.RuntimePin{Path: filepath.Join(destination, "NOTICE.txt"), SHA256: adbReviewedNoticeSHA256})
	if _, err := os.Lstat(destination); os.IsNotExist(err) {
		parent := filepath.Dir(destination)
		staging, err := os.MkdirTemp(parent, ".adb-candidate-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(staging)
		for _, pin := range pins {
			name := filepath.Base(pin.Path)
			mode := os.FileMode(0600)
			if name == "adb.exe" {
				mode = 0700
			}
			file, err := os.OpenFile(filepath.Join(staging, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return err
			}
			_, copyErr := integrity.CopyVerified(ctx, filepath.Join(candidate, name), pin.SHA256, 16<<20, file)
			if err := errors.Join(copyErr, file.Sync(), file.Close()); err != nil {
				return err
			}
		}
		if err := syncDirectory(staging); err != nil {
			return err
		}
		if err := os.Rename(staging, destination); err != nil {
			return err
		}
		if err := syncDirectory(parent); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(destination); err != nil || resolved != destination {
		return errors.New("unsafe staged Windows ADB bundle")
	}
	entries, err := os.ReadDir(destination)
	if err != nil || len(entries) != len(pins) {
		return errors.New("unexpected files in the staged Windows ADB bundle")
	}
	notice, err := integrity.SampleFileLimit(ctx, filepath.Join(destination, "NOTICE.txt"), 2<<20)
	if err != nil || notice.SHA256 != adbReviewedNoticeSHA256 {
		return errors.New("staged Windows ADB license notice failed verification")
	}
	return nil
}
