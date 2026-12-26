package investigation

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/updates"
)

type ReadinessFile struct {
	Role     string `json:"role"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Expected string `json:"expected_sha256,omitempty"`
	Observed string `json:"observed_sha256,omitempty"`
	Size     int64  `json:"size"`
}
type CatalogReadiness struct {
	Oldest      string `json:"indicator_date"`
	Latest      string `json:"latest_indicator_date"`
	Reviewed    string `json:"catalog_review_date"`
	Collections int    `json:"catalog_collections"`
	MatchedAt   string `json:"catalog_matched_at,omitempty"`
}

func catalogReadiness(config string, loaded database.VerifiedIOC, now time.Time) *CatalogReadiness {
	check := model.Check{IndicatorDate: loaded.Package.Source.Updated.UTC().Format(time.DateOnly)}
	describeCatalog(&check, loaded.Package.ReviewProvenance)
	if check.CatalogCollections == 0 {
		return nil
	}
	describeCatalogMatch(&check, config, loaded, now)
	return &CatalogReadiness{Oldest: check.IndicatorDate, Latest: check.LatestIndicatorDate, Reviewed: check.CatalogReviewDate, Collections: check.CatalogCollections, MatchedAt: check.CatalogMatchedAt}
}

type EngineReadiness struct {
	Catalog         *CatalogReadiness `json:"catalog,omitempty"`
	MetadataModules int               `json:"metadata_modules,omitempty"`

	ID             string          `json:"id"`
	State          string          `json:"state"`
	Reason         string          `json:"reason"`
	Version        string          `json:"version,omitempty"`
	ReleaseVersion string          `json:"release_version,omitempty"`
	Expires        string          `json:"expires,omitempty"`
	DatabaseHealth string          `json:"database_health,omitempty"`
	Files          []ReadinessFile `json:"files"`
}
type ProtectedProfileReadiness struct {
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type ReadinessSnapshot struct {
	Schema           int                        `json:"schema"`
	Checked          time.Time                  `json:"checked_at"`
	Platform         string                     `json:"platform"`
	IntegrityBlocked bool                       `json:"integrity_blocked"`
	Executed         bool                       `json:"executed"`
	Engines          []EngineReadiness          `json:"engines"`
	ProtectedProfile *ProtectedProfileReadiness `json:"protected_profile,omitempty"`
	Maintenance      *MaintenanceSnapshot       `json:"maintenance,omitempty"`
}
type readinessNeed struct {
	role, path, hash string
	limit            int64
}

// Readiness inspects configured local files and the active signed IOC store only.
// No engine, device command, update/download or model inference is executed.
func (s *Service) Readiness(parent context.Context) (ReadinessSnapshot, error) {
	return s.readiness(parent, false)
}

// ProtectedReadiness applies the launcher's module policy to the inspected files.
func (s *Service) ProtectedReadiness(parent context.Context) (ReadinessSnapshot, error) {
	return s.readiness(parent, true)
}

func (s *Service) readiness(parent context.Context, protected bool) (ReadinessSnapshot, error) {
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	ctx, done, err := s.sourceTask(ctx, "READINESS_CHECK", true)
	if err != nil {
		return ReadinessSnapshot{}, err
	}
	defer done()
	c := s.taskConfig()
	s.mu.Lock()
	blocked := s.integrityBlockedLocked()
	s.mu.Unlock()
	snapshot, err := inspectReadiness(ctx, c, runtime.GOOS+"/"+runtime.GOARCH, blocked)
	if err == nil && protected {
		status := protectedProfileStatus(ctx, c, snapshot)
		snapshot.ProtectedProfile = &status
	} else if err == nil {
		snapshot.Maintenance = readMaintenanceSnapshot(c.ConfigPath)
	}
	return snapshot, err
}

func protectedProfileStatus(ctx context.Context, c Config, snapshot ReadinessSnapshot) ProtectedProfileReadiness {
	if snapshot.IntegrityBlocked || configurationIntegrityBlocked(c) {
		return ProtectedProfileReadiness{"BLOCKED", "Owner profile has an integrity stop"}
	}
	config, err := integrity.SampleFileLimit(ctx, c.ConfigPath, 1<<20)
	if err != nil || c.ConfigSHA256 == "" || config.SHA256 != c.ConfigSHA256 {
		return ProtectedProfileReadiness{"BLOCKED", "Owner configuration changed or could not be verified"}
	}
	if err := verifyProtectedProfile(ctx, c, snapshot); err != nil {
		return ProtectedProfileReadiness{"BLOCKED", err.Error()}
	}
	for _, engine := range snapshot.Engines {
		if engine.State == "PARTIAL" && engine.Reason == "DATABASE_AGED" {
			return ProtectedProfileReadiness{"PARTIAL", "Historical IOC data remains within its authorization window"}
		}
	}
	return ProtectedProfileReadiness{Status: "FILES_VERIFIED"}
}

func inspectReadiness(ctx context.Context, c Config, platform string, blocked bool) (ReadinessSnapshot, error) {
	if len(c.NativeEngines) > 3 {
		return ReadinessSnapshot{}, errors.New("native enrollment exceeds supported engine count")
	}
	for _, native := range c.NativeEngines {
		if native.Kind != "yara" && native.Kind != "clamav" && native.Kind != "yara-x" {
			return ReadinessSnapshot{}, errors.New("unsupported native engine enrollment")
		}
	}
	out := ReadinessSnapshot{Schema: 1, Platform: platform, IntegrityBlocked: blocked, Engines: []EngineReadiness{}}
	remaining := int64(1 << 30)
	cache := map[readinessNeed]ReadinessFile{}
	check := func(need readinessNeed) ReadinessFile {
		if old, ok := cache[need]; ok {
			return old
		}
		file := ReadinessFile{Role: need.role, Name: filepath.Base(need.path), Status: "NOT_CONFIGURED", Size: -1}
		if need.path == "" && need.hash == "" {
			file.Name = ""
			return file
		}
		decoded, e := hex.DecodeString(need.hash)
		if e != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != need.hash {
			file.Status = "INVALID_PIN"
			return file
		}
		file.Expected = need.hash
		if !filepath.IsAbs(need.path) {
			file.Status = "INVALID_PATH"
			return file
		}
		limit := need.limit
		if remaining < limit {
			limit = remaining
		}
		// Reserve the entire observed file before reading, including failed reads.
		// A growth race cannot consume more than this complete-file reservation.
		info, statErr := os.Lstat(need.path)
		if statErr != nil || !info.Mode().IsRegular() {
			file.Status = "UNREADABLE"
			if os.IsNotExist(statErr) {
				file.Status = "MISSING"
			}
			cache[need] = file
			return file
		}
		if info.Size() < 0 || info.Size() > limit {
			file.Status = "BUDGET_EXCEEDED"
			cache[need] = file
			return file
		}
		remaining -= info.Size()
		sample, e := integrity.SampleFileLimit(ctx, need.path, info.Size())
		if e != nil {
			file.Status = "UNREADABLE"
			if os.IsNotExist(e) {
				file.Status = "MISSING"
			} else if info, statErr := os.Lstat(need.path); statErr == nil && info.Mode().IsRegular() && info.Size() > limit {
				file.Status = "BUDGET_EXCEEDED"
			}
		} else {
			file.Observed, file.Size = sample.SHA256, sample.Size
			file.Status = "VERIFIED"
			if sample.SHA256 != need.hash {
				file.Status = "INTEGRITY_FAILED"
			}
		}
		cache[need] = file
		return file
	}
	linux := platform == "linux/amd64"
	engine := func(id string, configured, supported bool, needs []readinessNeed) *EngineReadiness {
		row := EngineReadiness{ID: id, State: "NOT_CONFIGURED", Reason: "CONFIGURE", Files: []ReadinessFile{}}
		if !supported {
			row.State, row.Reason = "UNSUPPORTED", "LINUX_REQUIRED"
		} else if configured {
			row.State, row.Reason = "FILES_VERIFIED", "FILES_ONLY"
			for _, need := range needs {
				file := check(need)
				row.Files = append(row.Files, file)
				if file.Status != "VERIFIED" {
					row.State, row.Reason = "BLOCKED", "REVIEW_FILES"
				}
			}
		}
		out.Engines = append(out.Engines, row)
		return &out.Engines[len(out.Engines)-1]
	}
	python := readinessNeed{"INTERPRETER", c.Python, c.PythonSHA256, 64 << 20}
	helpers := []readinessNeed{}
	if c.PythonSandbox != nil && linux {
		helpers = []readinessNeed{{"SANDBOX", "/usr/bin/bwrap", c.PythonSandbox.BubblewrapSHA256, 64 << 20}, {"LIMITER", "/usr/bin/prlimit", c.PythonSandbox.PrlimitSHA256, 64 << 20}}
	}
	requireSandbox := func(row *EngineReadiness) {
		if c.PythonSandbox == nil && row.State != "NOT_CONFIGURED" && row.State != "UNSUPPORTED" {
			row.State, row.Reason = "BLOCKED", "SANDBOX_REQUIRED"
		}
	}
	adbPins := []readinessNeed{{"EXECUTABLE", c.ADB, c.ADBSHA256, 256 << 20}}
	transport := broker.RequiredRuntimePins(c.ADB, c.ADBSHA256)
	for _, pin := range transport {
		adbPins = append(adbPins, readinessNeed{"RUNTIME", pin.Path, pin.SHA256, 64 << 20})
	}
	adb := engine("adb", c.ADB != "", true, adbPins)
	if c.ADBSHA256 == broker.LinuxADBReviewedSHA256 {
		adb.Version = broker.LinuxADBReviewedVersion
		adb.ReleaseVersion = adb.Version
	}
	if len(transport) != 0 {
		adb.Version = broker.ReviewedWindowsADBVersion(c.ADB, c.ADBSHA256)
		adb.ReleaseVersion = adb.Version
	}
	posture := engine("posture", c.Python != "" || c.PostureScript != "", true, append([]readinessNeed{python, {"SCRIPT", c.PostureScript, c.PostureSHA256, 1 << 20}}, helpers...))
	if posture.State == "FILES_VERIFIED" && (!linux || c.PythonSandbox == nil) {
		posture.Reason = "TRUSTED_PROCESS_ONLY"
	}
	ioc := engine("ioc", c.IOC != nil, linux, nil)
	iocHealth := "NOT_CONFIGURED"
	if c.IOC != nil && linux {
		for _, need := range append([]readinessNeed{python, {"SCRIPT", c.IOC.Script, c.IOC.SHA256, 1 << 20}}, helpers...) {
			file := check(need)
			ioc.Files = append(ioc.Files, file)
			if file.Status != "VERIFIED" {
				ioc.State, ioc.Reason = "BLOCKED", "REVIEW_FILES"
			}
		}
		requireSandbox(ioc)
		release, e := updates.HoldSource(ctx, c.IOC.Database.StoreRoot)
		var loaded database.VerifiedIOC
		if e == nil {
			loaded, e = database.LoadIOC(ctx, c.IOC.Database, time.Now().UTC())
			release()
		}
		iocHealth = "UNVERIFIED"
		if e == nil {
			iocHealth = loaded.Health
			ioc.Catalog = catalogReadiness(c.ConfigPath, loaded, time.Now().UTC())
			ioc.Version = loaded.Package.Source.Version
			ioc.Files = append(ioc.Files, ReadinessFile{Role: "DATABASE", Name: "blob-" + loaded.Activation.SHA256 + ".bin", Status: "VERIFIED", Expected: loaded.Activation.SHA256, Observed: loaded.Activation.SHA256, Size: int64(len(loaded.Raw))})
			var metadata updates.Metadata
			if json.Unmarshal(loaded.Activation.Metadata, &metadata) == nil {
				ioc.Expires = metadata.Expires.UTC().Format(time.RFC3339)
			}
			if iocHealth != "CURRENT" && ioc.State == "FILES_VERIFIED" {
				ioc.State, ioc.Reason = "PARTIAL", "DATABASE_AGED"
			}
		} else {
			ioc.State, ioc.Reason = "BLOCKED", "DATABASE_UNVERIFIED"
			if errors.Is(e, updates.ErrExpired) {
				iocHealth = "EXPIRED"
				ioc.Reason = "DATABASE_EXPIRED"
			} else if errors.Is(e, updates.ErrSignature) {
				iocHealth = "SIGNATURE_INVALID"
			} else if errors.Is(e, updates.ErrIntegrity) {
				iocHealth = "INTEGRITY_FAILED"
			}
		}
		ioc.DatabaseHealth = iocHealth
	}
	mvtNeeds := []readinessNeed{python}
	if c.MVT != nil {
		mvtNeeds = append(mvtNeeds, readinessNeed{"SCRIPT", c.MVT.Script, c.MVT.SHA256, 1 << 20}, readinessNeed{"ARCHIVE", c.MVT.Runtime.Archive, c.MVT.Runtime.SHA256, 128 << 20})
	}
	mvt := engine("mvt", c.MVT != nil, linux, append(mvtNeeds, helpers...))
	if c.MVT != nil {
		mvt.Version = c.MVT.Version
		mvt.ReleaseVersion = c.MVT.Version
		if linux {
			mvt.DatabaseHealth = iocHealth
			mvt.Catalog = ioc.Catalog
			mvt.Expires = ioc.Expires
		}
		requireSandbox(mvt)
		if mvt.State == "FILES_VERIFIED" && iocHealth != "CURRENT" {
			mvt.State, mvt.Reason = "BLOCKED", "DATABASE_UNVERIFIED"
			if iocHealth == "AGING" || iocHealth == "STALE" {
				mvt.State, mvt.Reason = "PARTIAL", "DATABASE_AGED"
			}
			if iocHealth == "EXPIRED" {
				mvt.Reason = "DATABASE_EXPIRED"
			}
		}
		if linux && c.MVT.Version == "" {
			mvt.State, mvt.Reason = "BLOCKED", "METADATA_REQUIRED"
		}
	}
	if c.DiskImageRuntime != nil {
		needs := []readinessNeed{python, {"ARCHIVE", c.DiskImageRuntime.Archive, c.DiskImageRuntime.SHA256, 128 << 20}}
		disk := engine("disk-image-files", true, linux, append(needs, helpers...))
		requireSandbox(disk)
	}
	signatureNeeds := []readinessNeed{python}
	if c.APKSignatures != nil {
		signatureNeeds = append(signatureNeeds, readinessNeed{"SCRIPT", c.APKSignatures.Script, c.APKSignatures.SHA256, 1 << 20},
			readinessNeed{"ARCHIVE", c.APKSignatures.Runtime.Archive, c.APKSignatures.Runtime.SHA256, 128 << 20})
	}
	if c.APKSignerRoot != "" {
		for _, pin := range process.APKSignerPins(c.APKSignerRoot) {
			signatureNeeds = append(signatureNeeds, readinessNeed{"RUNTIME", pin[0], pin[1], 160 << 20})
		}
	}
	signatures := engine("apk-signatures", c.APKSignatures != nil, linux, append(signatureNeeds, helpers...))
	if c.APKSignatures != nil {
		signatures.Version = "v2 / v3.0 / v3.1"
		if c.APKSignerRoot != "" && linux {
			signatures.Version += " / v1 (API 26)"
		}
		signatures.ReleaseVersion = c.APKSignatures.RuntimeVersion()
		if version := c.APKSignatures.CryptographyVersion; modules.IsReviewedAPKSignatureRuntime(version) {
			signatures.Version += " / cryptography " + version
		}
		requireSandbox(signatures)
		if signatures.State == "FILES_VERIFIED" && !c.APKSignatures.ReviewedScript() {
			signatures.State, signatures.Reason = "BLOCKED", "REVIEW_FILES"
		}
	}
	for _, kind := range []string{"yara", "clamav", "yara-x"} {
		needs := []readinessNeed{}
		count := 0
		version, expires := "", ""
		metadataOK := false
		expired := false
		for _, native := range c.NativeEngines {
			if native.Kind == kind {
				count++
				version = native.Version
				expires = native.Expires.UTC().Format(time.RFC3339)
				metadataOK = native.Version != "" && native.Publisher != "" && native.License != ""
				if kind == "yara" || kind == "yara-x" {
					metadataOK = metadataOK && (native.RulesFormat == "yar" || native.RulesFormat == "yara") && len(native.AdditionalRules) == 0
				} else {
					metadataOK = metadataOK && validReadinessClamFormat(native.RulesFormat)
				}
				expired = !native.Expires.After(time.Now())
				binary := process.YaraScannerPath(native.YaraExecutable)
				if kind == "yara" && native.YaraExecutable != "" {
					metadataOK = metadataOK && filepath.IsAbs(native.YaraExecutable) && native.ExecutableSHA256 == process.YaraReviewedSHA256 &&
						native.Version == process.YaraReviewedVersion
				}
				if kind == "clamav" {
					binary = process.ClamAVScannerPath(native.ClamAVRuntime)
				}
				if kind == "yara-x" {
					binary = native.Python
				}
				needs = []readinessNeed{{"EXECUTABLE", binary, native.ExecutableSHA256, 64 << 20}, {"DATABASE", native.RulesPath, native.RulesSHA256, 256 << 20}}
				if kind == "clamav" && native.ClamAVRuntime != "" {
					metadataOK = metadataOK && filepath.IsAbs(native.ClamAVRuntime) && native.ExecutableSHA256 == process.ClamAVVendorScannerSHA256
					for _, library := range process.ClamAVVendorFiles()[1:] {
						needs = append(needs, readinessNeed{"RUNTIME", filepath.Join(native.ClamAVRuntime, library.Name), library.SHA256, 32 << 20})
					}
				}
				if kind == "yara-x" {
					metadataOK = metadataOK && native.Version == engines.ReviewedYaraXVersion && engines.ReviewedYaraXScript(native.ScriptSHA256)
					needs = append(needs, readinessNeed{"SCRIPT", native.Script, native.ScriptSHA256, 1 << 20}, readinessNeed{"RUNTIME", native.Runtime.Archive, native.Runtime.SHA256, 128 << 20})
				}
				if _, err := process.MobileHashSet(native.AdditionalRules); err != nil || len(native.AdditionalRules) > 7 {
					metadataOK = false
				} else {
					for _, rule := range native.AdditionalRules {
						metadataOK = metadataOK && (validReadinessClamFormat(rule.Format) || kind == "clamav" && process.ReviewedMobileHashes(rule))
						needs = append(needs, readinessNeed{"DATABASE", rule.Path, rule.SHA256, 256 << 20})
					}
				}
			}
		}
		row := engine(kind, count > 0, linux, append(needs, helpers...))
		row.Version, row.Expires = version, expires
		row.ReleaseVersion, _, _ = strings.Cut(version, ";")
		if count > 0 && linux {
			var databaseBytes int64
			seen := map[string]bool{}
			for _, file := range row.Files {
				if file.Role == "DATABASE" {
					if file.Size > 0 {
						databaseBytes += file.Size
					}
					if seen[file.Expected] {
						metadataOK = false
					}
					seen[file.Expected] = true
				}
			}
			if databaseBytes > 512<<20 {
				metadataOK = false
			}
			requireSandbox(row)
			if count != 1 || !metadataOK {
				row.State, row.Reason = "BLOCKED", "METADATA_REQUIRED"
			} else if expired {
				row.State, row.Reason = "BLOCKED", "EXPIRED"
			}
		}
	}
	if c.AndroidQF == "" {
		row := engine("androidqf-live", false, true, nil)
		row.State, row.Reason = "NOT_CONFIGURED", "SAVED_IMPORT_ONLY"
	} else {
		needs := append([]readinessNeed{python, {"EXECUTABLE", c.AndroidQF, process.AndroidQFSHA256, 32 << 20}}, helpers...)
		// USB metadata acquisition depends on the same pinned broker as the
		// main scan, including the Windows transport libraries under WSL.
		needs = append(needs, adbPins...)
		row := engine("androidqf-live", true, linux, needs)
		requireSandbox(row)
		row.Version = process.AndroidQFVersion
		if row.State == "FILES_VERIFIED" {
			row.ReleaseVersion = process.AndroidQFVersion
			row.MetadataModules = len(androidQFMetadataModules())
			row.Reason = "ANDROIDQF_READ_ONLY_METADATA"
		}
	}
	if err := ctx.Err(); err != nil {
		return ReadinessSnapshot{}, err
	}
	for i := range out.Engines {
		row := &out.Engines[i]
		if len(row.Version) > 256 {
			row.Version = ""
			row.ReleaseVersion = ""
			row.State, row.Reason = "BLOCKED", "METADATA_REQUIRED"
		}
	}
	out.Checked = time.Now().UTC()
	return out, nil
}

func validReadinessClamFormat(format string) bool {
	switch format {
	case "hdb", "ndb", "ldb", "cvd", "cld":
		return true
	}
	return false
}
