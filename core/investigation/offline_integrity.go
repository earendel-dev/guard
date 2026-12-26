package investigation

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/buildinfo"
	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/guard"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

type offlineIntegrityKey struct{}
type integrityFailureKey struct{}

type offlineIntegrity struct {
	monitor        *guard.Monitor
	baselineError  error
	cancel         context.CancelFunc
	stopWatch      context.CancelFunc
	done           chan struct{}
	stopOnce       sync.Once
	tripOnce       sync.Once
	tampered       atomic.Bool
	terminalError  error
	recorded       bool
	finalized      bool
	report         *model.Report
	mode           string
	callback       func()
	sourceReleases []func()
	persistence    string
	latchPath      string
}

func offlinePins(ctx context.Context, c Config, mode string) (map[string]string, error) {
	pins := map[string]string{}
	add := func(path, hash string) error {
		if old, exists := pins[path]; exists && old != hash {
			return errors.New("conflicting offline component pins")
		}
		pins[path] = hash
		return nil
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	sample, err := integrity.SampleFile(ctx, self)
	if err != nil {
		return nil, err
	}
	pins[self] = sample.SHA256 // observed startup identity, not publisher attestation
	if c.ConfigPath != "" {
		if err = add(c.ConfigPath, c.ConfigSHA256); err != nil {
			return nil, err
		}
	}
	if mode == "PRESERVING_BACKUP" || mode == preservingInterrupted || c.PythonSandbox == nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return pins, nil
	}
	components := [][2]string{}
	if protectedModulesRequired() && c.ClamAVRefresh != nil {
		components = append(components, [2]string{clamCertPath, c.ClamAVRefresh.VendorCertSHA256})
	}
	samsung := mode == "IMPORTING_SAMSUNG_BACKUP"
	usesIOCMatcher := mode == "OFFLINE_REANALYSIS" || mode == "IMPORTING_ANDROIDQF" || samsung || mode == diskImageAnalysisMode && c.DiskImageRuntime != nil
	usesAPKVerifier := usesIOCMatcher && c.APKSignatures != nil && c.APKSignatures.ReviewedScript()
	usesDiskFiles := c.DiskImageRuntime != nil && (mode == diskImageAnalysisMode || mode == "OFFLINE_REANALYSIS")
	usesMVT := !samsung && (mode != diskImageAnalysisMode || usesDiskFiles) && c.MVT != nil && c.IOC != nil
	usesPython := usesAPKVerifier || usesMVT || usesDiskFiles || usesIOCMatcher && c.IOC != nil
	if usesPython {
		components = append(components, [2]string{c.Python, c.PythonSHA256})
		if c.IOC != nil && usesIOCMatcher {
			components = append(components, [2]string{c.IOC.Script, c.IOC.SHA256})
		}
	}
	if usesAPKVerifier {
		if c.APKSignerRoot != "" {
			components = append(components, process.APKSignerPins(c.APKSignerRoot)...)
		}
		components = append(components, [2]string{c.APKSignatures.Script, c.APKSignatures.SHA256}, [2]string{c.APKSignatures.Runtime.Archive, c.APKSignatures.Runtime.SHA256})
	}
	if usesMVT {
		components = append(components, [2]string{c.MVT.Script, c.MVT.SHA256}, [2]string{c.MVT.Runtime.Archive, c.MVT.Runtime.SHA256})
	}
	if usesDiskFiles {
		components = append(components, [2]string{c.DiskImageRuntime.Archive, c.DiskImageRuntime.SHA256})
		if mode == diskImageAnalysisMode && c.APKSignatures != nil && c.APKSignatures.ReviewedScript() {
			components = append(components, [2]string{c.APKSignatures.Script, c.APKSignatures.SHA256},
				[2]string{c.APKSignatures.Runtime.Archive, c.APKSignatures.Runtime.SHA256})
		}
	}
	for _, engine := range c.NativeEngines {
		binary := process.YaraScannerPath(engine.YaraExecutable)
		if engine.Kind == "clamav" {
			binary = process.ClamAVScannerPath(engine.ClamAVRuntime)
			if engine.ClamAVRuntime != "" {
				for _, library := range process.ClamAVVendorFiles()[1:] {
					components = append(components, [2]string{filepath.Join(engine.ClamAVRuntime, library.Name), library.SHA256})
				}
			}
		} else if engine.Kind == "yara-x" {
			binary = engine.Python
			components = append(components, [2]string{engine.Script, engine.ScriptSHA256}, [2]string{engine.Runtime.Archive, engine.Runtime.SHA256})
		} else if engine.Kind != "yara" {
			return nil, errors.New("unsupported offline native engine")
		}
		components = append(components, [2]string{binary, engine.ExecutableSHA256}, [2]string{engine.RulesPath, engine.RulesSHA256})
		for _, rules := range engine.AdditionalRules {
			components = append(components, [2]string{rules.Path, rules.SHA256})
		}
	}
	if len(components) != 0 {
		components = append(components, [2]string{"/usr/bin/bwrap", c.PythonSandbox.BubblewrapSHA256}, [2]string{"/usr/bin/prlimit", c.PythonSandbox.PrlimitSHA256})
	}
	for _, component := range components {
		if err = add(component[0], component[1]); err != nil {
			return nil, err
		}
	}
	return pins, nil
}

func (s *offlineIntegrity) trip() {
	s.tripOnce.Do(func() {
		s.tampered.Store(true)
		if s.callback != nil {
			s.callback()
		}
		s.cancel()
	})
}

func beginOfflineIntegrity(parent context.Context, c Config, mode string) (context.Context, *offlineIntegrity) {
	ctx, cancel := context.WithCancel(parent)
	watch, stop := context.WithCancel(ctx)
	s := &offlineIntegrity{cancel: cancel, stopWatch: stop, done: make(chan struct{}), mode: mode}
	s.latchPath, _ = integrityLatchPath(c) // the public gate already checked the location
	previousCallback, _ := parent.Value(integrityFailureKey{}).(func() string)
	s.callback = func() {
		if previousCallback != nil {
			s.persistence = previousCallback()
		} else if path, err := integrityLatchPath(c); err == nil {
			s.persistence = persistIntegrityLatch(path)
		} else {
			s.persistence = "CHECK_FAILED"
		}
	}
	pins, err := offlinePins(ctx, c, mode)
	if err == nil {
		s.monitor, err = guard.NewContext(ctx, pins)
	}
	if err == nil {
		err = s.monitor.StartEvents(ctx)
	}
	s.baselineError = err
	ctx = context.WithValue(ctx, offlineIntegrityKey{}, s)
	if err != nil {
		close(s.done)
		if parent.Err() == nil {
			s.trip()
		}
		return ctx, s
	}
	go func() {
		defer close(s.done)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-watch.Done():
				return
			case <-s.monitor.Failed():
				s.trip()
				return
			case <-ticker.C:
				if err := s.check(watch); err != nil && watch.Err() == nil {
					s.trip()
					return
				}
			}
		}
	}()
	return ctx, s
}

func (s *offlineIntegrity) stopAndCheck() {
	s.stopOnce.Do(func() {
		s.stopWatch()
		<-s.done
		if s.monitor != nil && s.baselineError == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			s.terminalError = s.check(ctx)
			if errors.Is(s.terminalError, guard.ErrUntrusted) {
				s.trip()
			}
		}
		if s.monitor != nil {
			if err := s.monitor.StopEvents(); errors.Is(err, guard.ErrUntrusted) {
				s.terminalError = errors.Join(s.terminalError, err)
				s.trip()
			}
		}
	})
}

func offlineScope(ctx context.Context) *offlineIntegrity {
	s, _ := ctx.Value(offlineIntegrityKey{}).(*offlineIntegrity)
	return s
}

func (s *offlineIntegrity) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if blocked, _ := inspectIntegrityLatch(s.latchPath); blocked {
		return guard.ErrUntrusted
	}
	return s.monitor.CheckContext(ctx)
}

func recordOfflineIntegrity(ctx context.Context, v *vault.Vault, r *model.Report, log *audit.Log) error {
	s := offlineScope(ctx)
	if s == nil {
		return nil
	}
	s.stopAndCheck()
	if s.recorded {
		return errors.New("offline integrity record already finalized")
	}
	if s.persistence != "" {
		recordIntegrityPersistence(r, s.persistence)
	}
	if s.tampered.Load() {
		if r.Host == nil {
			r.Host = map[string]any{}
		}
		r.Host["trust"] = "TAMPERING_SUSPECTED"
	}
	err := recordRuntimeIntegrity(v, r, log, s.monitor, errors.Join(s.baselineError, s.terminalError))
	if err == nil {
		s.recorded = true
		s.report = r
	}
	return err
}

func checkpointOfflineIntegrity(ctx context.Context) error {
	s := offlineScope(ctx)
	if s == nil {
		return nil
	}
	if err := s.check(ctx); err != nil {
		if ctx.Err() == nil {
			s.trip()
		}
		return err
	}
	return nil
}

func genericOfflineFailure(v *vault.Vault, mode string) *model.Report {
	return &model.Report{Schema: 1, Version: buildinfo.Version, CaseID: v.ID, Started: time.Now().UTC(), Device: map[string]string{}, Host: map[string]any{"trust": "UNKNOWN"}, Findings: []model.Finding{}, Checks: []model.Check{{ID: mode, Status: "NOT_RUN", Reason: "Runtime integrity stopped this offline workflow; available artifacts remain in the complete case inventory", Tool: "guard-guard"}}, Limitations: []string{"Offline work interrupted by runtime integrity failure; no complete-source preservation or completed analysis is claimed."}}
}

// Runs before the raw workflow's deferred log.Close, retaining partial data even
// when cancellation returns from source copying before the normal finalizer.
func finalizeOfflineTamper(ctx context.Context, v *vault.Vault, log *audit.Log, logPath string, result **model.Report, path *string, returnError *error) {
	s := offlineScope(ctx)
	if s == nil {
		return
	}
	s.stopAndCheck()
	if !s.tampered.Load() {
		return
	}
	*returnError = errors.Join(*returnError, guard.ErrUntrusted)
	if s.recorded {
		if s.finalized {
			*result, *path = s.report, v.Root
		}
		return
	}
	r := s.report
	if r == nil {
		r = genericOfflineFailure(v, s.mode)
	}
	if err := recordOfflineIntegrity(ctx, v, r, log); err != nil {
		*returnError = errors.Join(*returnError, err)
		return
	}
	if err := finalizeCase(v, r, log, logPath, "offline-session"); err != nil {
		*returnError = errors.Join(*returnError, err)
		return
	}
	*result, *path = r, v.Root
}

func runGuardedOffline(parent context.Context, c Config, mode string, run func(context.Context) (*model.Report, string, error), sources ...string) (*model.Report, string, error) {
	if err := parent.Err(); err != nil {
		return nil, "", err
	}
	// Also covers the direct CLI/Go entry points, before opening saved evidence.
	if configurationIntegrityBlocked(c) {
		return nil, "", guard.ErrUntrusted
	}
	// This also applies to exportable preflight-failure cases, before the raw
	// workflow gets a chance to enforce its normal immutable-source checks.
	for _, source := range sources {
		resolved, err := resolveDestination(source)
		if err != nil {
			return nil, "", err
		}
		for _, destination := range []string{c.EvidenceRoot, c.KeyRoot} {
			output, err := resolveDestination(destination)
			if err != nil {
				return nil, "", err
			}
			rel, err := filepath.Rel(resolved, output)
			if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				return nil, "", errors.New("offline output and keys must be outside the immutable source, including failed preflight")
			}
		}
	}
	releaseConfig, err := configuration.Hold(parent, c.ConfigPath, c.ConfigSHA256)
	if err != nil {
		return nil, "", err
	}
	defer releaseConfig()
	if mode != "PRESERVING_BACKUP" && mode != preservingInterrupted {
		if err := checkRequiredModules(parent, c); err != nil {
			return nil, "", err
		}
	}
	ctx, scope := beginOfflineIntegrity(parent, c, mode)
	defer scope.cancel()
	defer func() {
		for i := len(scope.sourceReleases) - 1; i >= 0; i-- {
			scope.sourceReleases[i]()
		}
	}()
	defer scope.stopAndCheck()
	if scope.baselineError != nil {
		if !scope.tampered.Load() {
			return nil, "", scope.baselineError
		}
		v, err := vault.New(c.EvidenceRoot, c.KeyRoot)
		if err != nil {
			return nil, "", errors.Join(guard.ErrUntrusted, err)
		}
		log, err := v.NewAuditLog()
		if err != nil {
			return nil, v.Root, errors.Join(guard.ErrUntrusted, err)
		}
		defer log.Close()
		r := genericOfflineFailure(v, mode)
		if err = recordOfflineIntegrity(ctx, v, r, log); err == nil {
			err = finalizeCase(v, r, log, filepath.Join(v.Root, "audit.pending"), "offline-session")
		}
		return r, v.Root, errors.Join(guard.ErrUntrusted, err)
	}
	r, path, err := run(ctx)
	scope.stopAndCheck()
	if scope.tampered.Load() {
		err = errors.Join(err, guard.ErrUntrusted)
	}
	return r, path, errors.Join(err, scope.terminalError)
}

func trackAcceptedIOC(ctx context.Context, registry database.RegistryEntry, loaded database.VerifiedIOC, stateHash string) error {
	return trackOfflinePins(ctx, map[string]string{
		filepath.Join(registry.StoreRoot, "blob-"+loaded.Activation.SHA256+".bin"): loaded.Activation.SHA256,
		filepath.Join(registry.StoreRoot, "state.json"):                            stateHash,
	})
}

func trackOfflinePins(ctx context.Context, pins map[string]string) error {
	s := offlineScope(ctx)
	if s == nil {
		return nil
	}
	if err := s.monitor.AddContext(ctx, pins); err != nil {
		if ctx.Err() == nil {
			s.trip()
		}
		return err
	}
	return nil
}
