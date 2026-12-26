package investigation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/process"
)

type ClamAVEngineResult struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// RefreshClamAVEngine activates the reviewed Cisco Talos engine as a pinned
// private closure. Database retrieval continues through the enrolled FreshClam.
func RefreshClamAVEngine(parent context.Context, c Config, candidate string) (ClamAVEngineResult, error) {
	result := ClamAVEngineResult{}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() == 0 ||
		c.PythonSandbox == nil || c.ConfigSHA256 == "" || !filepath.IsAbs(c.ConfigPath) {
		return result, errors.New("ClamAV engine refresh requires an enrolled unprivileged Linux amd64 owner profile")
	}
	if configurationIntegrityBlocked(c) {
		return result, errors.New("owner profile has an integrity stop")
	}
	if err := requireClamAVPair(c); err != nil {
		return result, err
	}
	resolved, err := filepath.EvalSymlinks(c.ConfigPath)
	if err != nil || resolved != c.ConfigPath {
		return result, errors.New("ClamAV engine refresh requires a canonical owner configuration")
	}
	index := -1
	for i, engine := range c.NativeEngines {
		if engine.Kind == "clamav" {
			if index >= 0 {
				return result, errors.New("duplicate ClamAV enrollment")
			}
			index = i
		}
	}
	engine := c.NativeEngines[index]
	ctx, cancel := context.WithTimeout(parent, 3*time.Minute)
	defer cancel()
	if engine.ClamAVRuntime != "" {
		if engine.ExecutableSHA256 != process.ClamAVVendorScannerSHA256 ||
			strings.SplitN(engine.Version, ";", 2)[0] != process.ClamAVVendorVersion ||
			verifyClamAVClosure(ctx, engine.ClamAVRuntime) != nil {
			return result, errors.New("active vendor ClamAV runtime failed verification")
		}
		return ClamAVEngineResult{"UP_TO_DATE", process.ClamAVVendorVersion, process.ClamAVVendorScannerSHA256}, nil
	}
	if strings.SplitN(engine.Version, ";", 2)[0] != "1.5.4" {
		return result, errors.New("the enrolled ClamAV does not have a reviewed upgrade path")
	}
	scanner, err := integrity.SampleFileLimit(ctx, process.ClamAVScannerPath(""), 64<<20)
	if err != nil || scanner.SHA256 != engine.ExecutableSHA256 {
		return result, errors.New("active Ubuntu scanner failed verification")
	}
	if c.ClamAVRefresh.VendorCertSHA256 != process.ClamAVVendorCertSHA256 {
		return result, errors.New("ClamAV engine update requires the reviewed vendor certificate")
	}

	root := filepath.Join(filepath.Dir(c.ConfigPath), "clamav-engine-updates")
	if !disjointSourceStorage(root, c) {
		return result, errors.New("ClamAV engine update storage overlaps case or key storage")
	}
	if err := os.Mkdir(root, 0700); err != nil && !os.IsExist(err) {
		return result, err
	}
	if real, err := filepath.EvalSymlinks(root); err != nil || real != root || integrity.RestrictDirectory(root) != nil {
		return result, errors.New("invalid private ClamAV engine update directory")
	}
	release, err := configuration.TryMaintenanceLock(filepath.Join(root, "refresh.lock"))
	if err != nil {
		return result, err
	}
	defer release()
	destination := filepath.Join(root, "clamav-"+process.ClamAVVendorVersion)
	if err := stageClamAVClosure(ctx, candidate, destination); err != nil {
		return result, err
	}
	engine.ClamAVRuntime = destination
	engine.ExecutableSHA256 = process.ClamAVVendorScannerSHA256
	if _, details, found := strings.Cut(engine.Version, ";"); found {
		engine.Version = process.ClamAVVendorVersion + ";" + details
	} else {
		engine.Version = process.ClamAVVendorVersion
	}
	if err := verifyClamAVEngineProbe(ctx, c, engine); err != nil {
		return result, err
	}
	if configurationIntegrityBlocked(c) {
		return result, errors.New("owner profile has an integrity stop")
	}
	if err := persistClamEnrollment(ctx, c, index, engine); err != nil {
		return result, err
	}
	return ClamAVEngineResult{"UPDATED", process.ClamAVVendorVersion, process.ClamAVVendorScannerSHA256}, nil
}

func verifyClamAVEngineProbe(ctx context.Context, c Config, engine engines.CapturedConfig) error {
	eicar := "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
	result := engines.ScanCaptured(ctx, *c.PythonSandbox, engine, map[string][]byte{
		"negative.txt": []byte("Guard inert control for ClamAV maintenance\n"),
		"positive.txt": []byte(eicar),
	}, time.Now().UTC())
	if result.Status != "COMPLETED" || len(result.Artifacts) != 2 ||
		result.Artifacts[0].Artifact != "negative.txt" || len(result.Artifacts[0].Matches) != 0 ||
		result.Artifacts[1].Artifact != "positive.txt" || !hasEICARMatch(result.Artifacts[1].Matches) {
		return fmt.Errorf("candidate ClamAV engine failed isolated controls: %s (%v, %v)", result.Reason, result.Errors, result.Output)
	}
	return nil
}

func hasEICARMatch(matches []string) bool {
	for _, match := range matches {
		if strings.Contains(strings.ToUpper(match), "EICAR") {
			return true
		}
	}
	return false
}

func verifyClamAVClosure(ctx context.Context, root string) error {
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || !filepath.IsAbs(root) || resolved != root {
		return errors.New("ClamAV runtime requires a canonical directory")
	}
	for _, file := range process.ClamAVVendorFiles() {
		got, err := integrity.SampleFileLimit(ctx, filepath.Join(root, file.Name), 32<<20)
		if err != nil || got.SHA256 != file.SHA256 {
			return errors.New("ClamAV runtime component failed verification: " + file.Name)
		}
	}
	return nil
}

func stageClamAVClosure(ctx context.Context, candidate, target string) error {
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		if err != nil {
			return err
		}
		return verifyClamAVClosure(ctx, target)
	}
	if err := verifyClamAVClosure(ctx, candidate); err != nil {
		return err
	}
	pending, err := os.MkdirTemp(filepath.Dir(target), ".clamav-runtime-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(pending)
	for _, component := range process.ClamAVVendorFiles() {
		file, err := os.OpenFile(filepath.Join(pending, component.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, copyErr := integrity.CopyVerified(ctx, filepath.Join(candidate, component.Name), component.SHA256, 32<<20, file)
		if err := errors.Join(copyErr, file.Sync(), file.Close()); err != nil {
			return err
		}
	}
	if err := syncDirectory(pending); err != nil {
		return err
	}
	if err := os.Rename(pending, target); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(target))
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
