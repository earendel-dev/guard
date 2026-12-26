package investigation

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/process"
)

type ClamAVRefreshConfig struct {
	FreshClamSHA256  string `json:"freshclam_sha256"`
	SigtoolSHA256    string `json:"sigtool_sha256"`
	VendorCertSHA256 string `json:"vendor_cert_sha256"`
}

type ClamAVRefreshResult struct {
	Status    string    `json:"status"`
	CheckedAt time.Time `json:"checked_at"`
	Daily     uint64    `json:"daily_version"`
	Main      uint64    `json:"main_version"`
	Bytecode  uint64    `json:"bytecode_version,omitempty"`
	Expires   time.Time `json:"expires"`
}

type clamDatabase struct {
	rule    process.NativeRules
	version uint64
	built   time.Time
}

const freshclamPath = "/usr/bin/freshclam"
const sigtoolPath = "/usr/bin/sigtool"
const clamCertPath = "/etc/clamav/certs/clamav.crt"

// RefreshClamAV downloads vendor data into private staging and publishes new
// configuration only after both version checks and an isolated compatibility scan.
func RefreshClamAV(parent context.Context, c Config) (ClamAVRefreshResult, error) {
	now := time.Now().UTC()
	result := ClamAVRefreshResult{CheckedAt: now}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() == 0 ||
		c.ClamAVRefresh == nil || c.PythonSandbox == nil || !filepath.IsAbs(c.ConfigPath) || c.ConfigSHA256 == "" {
		return result, errors.New("ClamAV refresh requires an enrolled unprivileged Linux amd64 owner profile")
	}
	if configurationIntegrityBlocked(c) {
		return result, errors.New("owner profile has an integrity stop")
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
	if index < 0 {
		return result, errors.New("ClamAV is not enrolled")
	}
	engine := c.NativeEngines[index]
	for path, pin := range map[string]string{
		freshclamPath: c.ClamAVRefresh.FreshClamSHA256, sigtoolPath: c.ClamAVRefresh.SigtoolSHA256,
		process.ClamAVScannerPath(engine.ClamAVRuntime): engine.ExecutableSHA256, clamCertPath: c.ClamAVRefresh.VendorCertSHA256,
	} {
		if got, err := integrity.Digest(path); err != nil || got != pin {
			return result, fmt.Errorf("enrolled maintenance component changed: %s", filepath.Base(path))
		}
	}
	active, err := clamVendorRules(engine)
	if err != nil {
		return result, err
	}
	supplements, err := process.MobileHashSet(engine.AdditionalRules)
	if err != nil {
		return result, err
	}
	for _, rule := range supplements {
		if got, err := integrity.Digest(rule.Path); err != nil || got != rule.SHA256 {
			return result, errors.New("enrolled mobile hash database changed")
		}
	}
	ctx, cancel := context.WithTimeout(parent, 4*time.Minute)
	defer cancel()
	configPath, err := filepath.EvalSymlinks(c.ConfigPath)
	if err != nil || configPath != c.ConfigPath {
		return result, errors.New("maintenance requires a canonical owner configuration path")
	}
	root := filepath.Join(filepath.Dir(c.ConfigPath), "clamav-updates")
	if !disjointSourceStorage(root, c) {
		return result, errors.New("maintenance storage overlaps case or key storage")
	}
	if err := os.Mkdir(root, 0700); err != nil && !os.IsExist(err) {
		return result, err
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || resolved != root || integrity.RestrictDirectory(root) != nil {
		return result, errors.New("invalid private maintenance directory")
	}
	release, err := configuration.TryMaintenanceLock(filepath.Join(root, "refresh.lock"))
	if err != nil {
		return result, err
	}
	defer release()
	staging, err := os.MkdirTemp(root, "databases-")
	if err != nil {
		return result, err
	}
	retain := false
	defer func() {
		if !retain {
			_ = os.RemoveAll(staging)
		}
	}()
	previous := map[string]clamDatabase{}
	for kind, rule := range active {
		base := filepath.Base(rule.Path)
		copyPath := filepath.Join(staging, base)
		file, err := os.OpenFile(copyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return result, err
		}
		_, err = integrity.CopyVerified(ctx, rule.Path, rule.SHA256, 256<<20, file)
		if err := errors.Join(err, file.Close()); err != nil {
			return result, err
		}
		row, err := inspectClamDatabase(ctx, staging, copyPath, c.ClamAVRefresh.SigtoolSHA256)
		if err != nil {
			return result, err
		}
		row.rule = rule
		previous[kind] = row
	}
	statePath := filepath.Join(root, "freshclam.dat")
	state, err := integrity.ReadFileBounded(statePath, 64<<10)
	if err == nil {
		if err := os.WriteFile(filepath.Join(staging, "freshclam.dat"), state, 0600); err != nil {
			return result, err
		}
	} else if !os.IsNotExist(err) {
		return result, err
	}
	settings := filepath.Join(staging, "freshclam.conf")
	config := "DatabaseMirror database.clamav.net\nConnectTimeout 15\nReceiveTimeout 55\nMaxAttempts 2\nScriptedUpdates yes\n"
	if engine.ClamAVRuntime != "" {
		// Only the isolated scanner loads executable signatures. FreshClam
		// fetches data, then sigtool verifies the signed vendor containers.
		config += "TestDatabases no\nBytecode yes\n"
	} else {
		config += "TestDatabases yes\nBytecode no\n"
	}
	if err := os.WriteFile(settings, []byte(config), 0600); err != nil {
		return result, err
	}
	fetch := process.RunMaintenance(ctx, freshclamPath, c.ClamAVRefresh.FreshClamSHA256, []string{"--config-file=" + settings, "--datadir=" + staging, "--stdout"}, staging)
	if err := saveFreshClamState(staging, statePath); err != nil {
		return result, err
	}
	if fetch.Err != nil || fetch.Truncated {
		return result, fmt.Errorf("FreshClam refresh failed (%v): %s", fetch.Err, strings.TrimSpace(string(fetch.Output)))
	}
	kinds := []string{"main", "daily"}
	if engine.ClamAVRuntime != "" {
		kinds = append(kinds, "bytecode")
	}
	candidates := make(map[string]clamDatabase, len(kinds))
	changed := false
	for _, kind := range kinds {
		candidate, err := pickClamDatabase(ctx, staging, kind, c.ClamAVRefresh.SigtoolSHA256)
		if err != nil {
			return result, err
		}
		old := previous[kind]
		if candidate.version < old.version || candidate.version == old.version && candidate.rule.SHA256 != old.rule.SHA256 {
			return result, errors.New("ClamAV database rollback or conflicting bytes at the same version")
		}
		changed = changed || candidate.version != old.version
		candidates[kind] = candidate
	}
	main, daily, bytecode := candidates["main"], candidates["daily"], candidates["bytecode"]
	now = time.Now().UTC()
	expiry := daily.built.Add(7 * 24 * time.Hour)
	if daily.built.After(now) || !expiry.After(now) {
		return result, errors.New("official daily database build date is outside the accepted freshness window")
	}
	result.Main, result.Daily, result.Bytecode = main.version, daily.version, bytecode.version
	if !changed {
		if !engine.Expires.After(now) {
			return result, errors.New("the active enrollment expired and no newer official database is available")
		}
		result.Status, result.Expires = "UP_TO_DATE", engine.Expires
		return result, nil
	}
	engine.RulesPath, engine.RulesFormat, engine.RulesSHA256 = main.rule.Path, main.rule.Format, main.rule.SHA256
	engine.Expires, engine.AdditionalRules = expiry, []process.NativeRules{daily.rule}
	engine.Version = fmt.Sprintf("%s; main %d, daily %d", strings.SplitN(engine.Version, ";", 2)[0], main.version, daily.version)
	if bytecode.version != 0 {
		engine.AdditionalRules = append(engine.AdditionalRules, bytecode.rule)
		engine.Version += fmt.Sprintf(", bytecode %d", bytecode.version)
	}
	if len(supplements) > 0 {
		engine.AdditionalRules = append(engine.AdditionalRules, supplements...)
		if m, err := process.MobileManifest(filepath.Dir(supplements[0].Path)); err == nil {
			engine.Version += fmt.Sprintf(", mobile SHA256 %d", m.Sequence)
		} else {
			engine.Version += ", mobile SHA256 2026-12-14"
		}
	}
	probe := engines.ScanCaptured(ctx, *c.PythonSandbox, engine, map[string][]byte{
		"fixture.txt": []byte("guard inert signature compatibility probe\n"),
	}, now)
	if probe.Status != "COMPLETED" || len(probe.Artifacts) != 1 || len(probe.Findings) != 0 {
		return result, errors.New("candidate databases failed the isolated compatibility scan")
	}
	paths := []string{staging, root}
	for _, kind := range kinds {
		paths = append(paths, candidates[kind].rule.Path)
	}
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			return result, err
		}
		err = errors.Join(file.Sync(), file.Close())
		if err != nil {
			return result, err
		}
	}
	// Reuse the already pinned copy of unchanged databases. An update retains
	// only the new database bytes and can be audited against the old config.
	rules := []*process.NativeRules{&main.rule}
	for i := range engine.AdditionalRules {
		if !process.ReviewedMobileHashes(engine.AdditionalRules[i]) {
			rules = append(rules, &engine.AdditionalRules[i])
		}
	}
	for _, current := range rules {
		kind, _ := clamDatabaseKind(filepath.Base(current.Path), current.Format)
		if old := previous[kind].rule; old.SHA256 == current.SHA256 {
			if err := os.Remove(current.Path); err != nil {
				return result, err
			}
			*current = old
		}
	}
	engine.RulesPath, engine.RulesFormat, engine.RulesSHA256 = main.rule.Path, main.rule.Format, main.rule.SHA256
	if configurationIntegrityBlocked(c) {
		return result, errors.New("owner profile has an integrity stop")
	}
	if got, err := integrity.Digest(clamCertPath); err != nil || got != c.ClamAVRefresh.VendorCertSHA256 {
		return result, errors.New("ClamAV vendor certificate changed during refresh")
	}
	// Keep the immutable database paths if publication reached the atomic save.
	// Recovery may need them even if the final directory sync reports an error.
	retain = true
	if err := persistClamEnrollment(ctx, c, index, engine); err != nil {
		return result, err
	}
	result.Status, result.Expires = "UPDATED", engine.Expires
	return result, nil
}

func saveFreshClamState(staging, destination string) error {
	path := filepath.Join(staging, "freshclam.dat")
	if _, err := integrity.ReadFileBounded(path, 64<<10); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	// FreshClam uses this file to retain vendor cooldowns even on a failed check.
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	return os.Rename(path, destination)
}

func clamDatabaseKind(name, format string) (string, bool) {
	kind, ext, valid := strings.Cut(name, ".")
	return kind, valid && (kind == "main" || kind == "daily" || kind == "bytecode") && (ext == "cvd" || ext == "cld") && format == ext
}

func clamVendorRules(engine engines.CapturedConfig) (map[string]process.NativeRules, error) {
	all := append([]process.NativeRules{{Path: engine.RulesPath, Format: engine.RulesFormat, SHA256: engine.RulesSHA256}}, engine.AdditionalRules...)
	rules := make(map[string]process.NativeRules, len(all))
	if _, err := process.MobileHashSet(engine.AdditionalRules); err != nil {
		return nil, err
	}
	for i, rule := range all {
		if i > 0 && process.ReviewedMobileHashes(rule) {
			continue
		}
		kind, ok := clamDatabaseKind(filepath.Base(rule.Path), rule.Format)
		if !ok || rules[kind].Path != "" || kind == "bytecode" && engine.ClamAVRuntime == "" {
			return nil, errors.New("unexpected or duplicate vendor database")
		}
		rules[kind] = rule
	}
	if rules["main"].Path == "" || rules["daily"].Path == "" {
		return nil, errors.New("ClamAV refresh requires the official main and daily databases")
	}
	return rules, nil
}

func pickClamDatabase(ctx context.Context, dir, kind, sigtoolPin string) (clamDatabase, error) {
	var path string
	for _, format := range []string{"cvd", "cld"} {
		candidate := filepath.Join(dir, kind+"."+format)
		if _, err := os.Lstat(candidate); os.IsNotExist(err) {
			continue
		} else if err != nil || path != "" {
			return clamDatabase{}, errors.New("ambiguous vendor database result")
		}
		path = candidate
	}
	if path == "" {
		return clamDatabase{}, errors.New("missing vendor database")
	}
	return inspectClamDatabase(ctx, dir, path, sigtoolPin)
}

func inspectClamDatabase(ctx context.Context, dir, path, sigtoolPin string) (clamDatabase, error) {
	sample, err := integrity.SampleFileLimit(ctx, path, 256<<20)
	if err != nil {
		return clamDatabase{}, err
	}
	output := process.RunMaintenance(ctx, sigtoolPath, sigtoolPin, []string{"--info", path}, dir)
	if output.Err != nil || output.Truncated {
		return clamDatabase{}, fmt.Errorf("sigtool rejected vendor database (%v)", output.Err)
	}
	row, err := parseClamDatabase(string(output.Output))
	if err != nil {
		return row, err
	}
	row.rule = process.NativeRules{Path: path, Format: strings.TrimPrefix(filepath.Ext(path), "."), SHA256: sample.SHA256}
	return row, nil
}

func parseClamDatabase(output string) (clamDatabase, error) {
	scanner := bufio.NewScanner(strings.NewReader(output))
	row := clamDatabase{}
	verified := false
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "Build time: "):
			row.built, _ = time.Parse("02 Jan 2006 15:04 -0700", strings.TrimPrefix(line, "Build time: "))
		case strings.HasPrefix(line, "Version: "):
			row.version, _ = strconv.ParseUint(strings.TrimPrefix(line, "Version: "), 10, 64)
		case line == "Verification OK.":
			verified = true
		}
	}
	if !verified || row.version == 0 || row.built.IsZero() {
		return clamDatabase{}, errors.New("missing authenticated vendor database metadata")
	}
	return row, scanner.Err()
}

func persistClamEnrollment(ctx context.Context, c Config, index int, engine engines.CapturedConfig) error {
	return persistNativeFields(ctx, c, index, map[string]any{
		"rules_path": engine.RulesPath, "rules_format": engine.RulesFormat, "rules_sha256": engine.RulesSHA256,
		"additional_rules": engine.AdditionalRules, "version": engine.Version, "expires": engine.Expires,
		"clamav_runtime": engine.ClamAVRuntime, "executable_sha256": engine.ExecutableSHA256,
	})
}

func persistNativeFields(ctx context.Context, c Config, index int, updates map[string]any) error {
	return updateNativeEnrollment(ctx, c, index, func(fields map[string]json.RawMessage) error {
		for name, value := range updates {
			encoded, err := json.Marshal(value)
			if err != nil {
				return err
			}
			fields[name] = encoded
		}
		return nil
	})
}

func updateNativeEnrollment(ctx context.Context, c Config, index int, update func(map[string]json.RawMessage) error) error {
	return updateNativeEnrollments(ctx, c, []int{index}, update)
}

func updateNativeEnrollments(ctx context.Context, c Config, indexes []int, update func(map[string]json.RawMessage) error) error {
	original, err := integrity.ReadFileBounded(c.ConfigPath, 1<<20)
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", sha256.Sum256(original)) != c.ConfigSHA256 {
		return errors.New("configuration changed before database activation")
	}
	var raw struct {
		Engines []json.RawMessage `json:"native_engines"`
	}
	if err := json.Unmarshal(original, &raw); err != nil {
		return errors.New("invalid native engine configuration")
	}
	for _, index := range indexes {
		if index < 0 || index >= len(raw.Engines) {
			return errors.New("invalid native engine configuration index")
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw.Engines[index], &fields); err != nil || fields == nil {
			return errors.New("invalid native engine configuration entry")
		}
		if err := update(fields); err != nil {
			return err
		}
		if raw.Engines[index], err = json.Marshal(fields); err != nil {
			return err
		}
	}
	_, err = persistOwnerFields(ctx, c, map[string]any{"native_engines": raw.Engines})
	return err
}
