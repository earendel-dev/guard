package investigation

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/process"
)

type YaraRefreshResult struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// RefreshYara activates one independently built, reviewed scanner. The source
// rules and their existing authorization window carry forward unchanged.
func RefreshYara(parent context.Context, c Config, candidate string) (YaraRefreshResult, error) {
	result := YaraRefreshResult{}
	index, err := yaraMaintenanceEngine(c, "yara")
	if err != nil {
		return result, err
	}
	engine := c.NativeEngines[index]
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	scanner, err := integrity.SampleFileLimit(ctx, process.YaraScannerPath(engine.YaraExecutable), 64<<20)
	if err != nil || scanner.SHA256 != engine.ExecutableSHA256 {
		return result, errors.New("active YARA scanner failed verification")
	}
	if engine.YaraExecutable != "" {
		if engine.Version != process.YaraReviewedVersion || scanner.SHA256 != process.YaraReviewedSHA256 {
			return result, errors.New("active private YARA scanner is not reviewed")
		}
		return YaraRefreshResult{"UP_TO_DATE", process.YaraReviewedVersion, process.YaraReviewedSHA256}, nil
	}
	if engine.Version != "4.5.0" {
		return result, errors.New("the enrolled YARA does not have a reviewed upgrade path")
	}
	root, release, err := lockYaraUpdateDirectory(c, "yara")
	if err != nil {
		return result, err
	}
	defer release()
	executable := filepath.Join(root, "yara-"+process.YaraReviewedVersion)
	if err := stageReviewedYara(ctx, candidate, executable); err != nil {
		return result, err
	}
	engine.YaraExecutable, engine.Version, engine.ExecutableSHA256 = executable, process.YaraReviewedVersion, process.YaraReviewedSHA256
	if err := verifyYaraCompatibility(ctx, c, engine, root); err != nil {
		return result, err
	}
	if configurationIntegrityBlocked(c) {
		return result, errors.New("owner profile has an integrity stop")
	}
	if err := persistNativeFields(ctx, c, index, map[string]any{
		"yara_executable": executable, "version": engine.Version, "executable_sha256": engine.ExecutableSHA256,
	}); err != nil {
		return result, err
	}
	return YaraRefreshResult{"UPDATED", process.YaraReviewedVersion, process.YaraReviewedSHA256}, nil
}

func yaraMaintenanceEngine(c Config, kind string) (int, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() == 0 ||
		c.PythonSandbox == nil || c.ConfigSHA256 == "" || !filepath.IsAbs(c.ConfigPath) {
		return -1, errors.New("YARA refresh requires an enrolled unprivileged Linux amd64 owner profile")
	}
	if configurationIntegrityBlocked(c) {
		return -1, errors.New("owner profile has an integrity stop")
	}
	if path, err := filepath.EvalSymlinks(c.ConfigPath); err != nil || path != c.ConfigPath {
		return -1, errors.New("YARA refresh requires a canonical owner configuration")
	}
	index := -1
	for i, engine := range c.NativeEngines {
		if engine.Kind == kind {
			if index >= 0 {
				return -1, fmt.Errorf("duplicate %s enrollment", kind)
			}
			index = i
		}
	}
	if index < 0 {
		return -1, fmt.Errorf("%s is not enrolled", kind)
	}
	return index, nil
}

func lockYaraUpdateDirectory(c Config, kind string) (string, func(), error) {
	root := filepath.Join(filepath.Dir(c.ConfigPath), kind+"-updates")
	if !disjointSourceStorage(root, c) {
		return "", nil, errors.New("YARA update storage overlaps case or key storage")
	}
	if err := os.Mkdir(root, 0700); err != nil && !os.IsExist(err) {
		return "", nil, err
	}
	if resolved, err := filepath.EvalSymlinks(root); err != nil || resolved != root || integrity.RestrictDirectory(root) != nil {
		return "", nil, errors.New("invalid private YARA update directory")
	}
	release, err := configuration.TryMaintenanceLock(filepath.Join(root, "refresh.lock"))
	return root, release, err
}

func stageReviewedYara(ctx context.Context, source, target string) error {
	if _, err := os.Lstat(target); os.IsNotExist(err) {
		if !filepath.IsAbs(source) {
			return errors.New("reviewed YARA candidate requires an absolute path")
		}
		file, err := os.CreateTemp(filepath.Dir(target), ".yara-scanner-")
		if err != nil {
			return err
		}
		defer os.Remove(file.Name())
		_, copyErr := integrity.CopyVerified(ctx, source, process.YaraReviewedSHA256, 64<<20, file)
		if err := errors.Join(copyErr, file.Sync(), file.Close()); err != nil {
			return err
		}
		if err := os.Link(file.Name(), target); err != nil {
			return err
		}
		if err := syncDirectory(filepath.Dir(target)); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	sample, err := integrity.SampleFileLimit(ctx, target, 64<<20)
	if err != nil || sample.SHA256 != process.YaraReviewedSHA256 {
		return errors.New("staged YARA scanner failed verification")
	}
	return nil
}

const yaraCompatibilityControl = "Guard inert YARA compatibility control\n"

func verifyYaraRuleLoading(ctx context.Context, c Config, engine engines.CapturedConfig) error {
	original := engines.ScanCaptured(ctx, *c.PythonSandbox, engine, map[string][]byte{"control.txt": []byte(yaraCompatibilityControl)}, time.Now().UTC())
	if original.Status != "COMPLETED" || len(original.Artifacts) != 1 || len(original.Artifacts[0].Matches) != 0 {
		return fmt.Errorf("%s candidate failed to load enrolled rules: %s", engine.Kind, original.Reason)
	}
	return nil
}

func verifyYaraCompatibility(ctx context.Context, c Config, engine engines.CapturedConfig, root string) error {
	if err := verifyYaraRuleLoading(ctx, c, engine); err != nil {
		return err
	}
	const rule = `import "dex"
rule GuardDEXMaintenance {
  strings: $marker = "GUARD_MAINTENANCE_DEX"
  condition: dex.header.file_size == filesize and $marker
}`
	file, err := os.CreateTemp(root, ".yara-rules-*.yar")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(rule)
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	digest, err := integrity.Digest(file.Name())
	if err != nil {
		return err
	}
	engine.RulesPath, engine.RulesFormat, engine.RulesSHA256 = file.Name(), "yar", digest
	dex := append(make([]byte, 112), "GUARD_MAINTENANCE_DEX"...)
	copy(dex, "dex\n035\x00")
	binary.LittleEndian.PutUint32(dex[32:], uint32(len(dex)))
	binary.LittleEndian.PutUint32(dex[36:], 112)
	binary.LittleEndian.PutUint32(dex[40:], 0x12345678)
	result := engines.ScanCaptured(ctx, *c.PythonSandbox, engine, map[string][]byte{
		"negative.txt": []byte(yaraCompatibilityControl), "positive.dex": dex,
	}, time.Now().UTC())
	if result.Status != "COMPLETED" || len(result.Artifacts) != 2 ||
		result.Artifacts[0].Artifact != "negative.txt" || len(result.Artifacts[0].Matches) != 0 ||
		result.Artifacts[1].Artifact != "positive.dex" || len(result.Artifacts[1].Matches) != 1 ||
		result.Artifacts[1].Matches[0] != "GuardDEXMaintenance" {
		return fmt.Errorf("%s candidate failed isolated DEX controls: %s (%v, %v)", engine.Kind, result.Reason, result.Errors, result.Output)
	}
	return nil
}
