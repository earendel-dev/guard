// Package investigation coordinates fail-visible, read-only acquisition sessions.
package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/buildinfo"
	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/guard"
	"github.com/earendel-dev/guard/core/host"
	"github.com/earendel-dev/guard/core/intelligence"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/policy"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/scheduler"
	"github.com/earendel-dev/guard/core/updates"
	"github.com/earendel-dev/guard/core/vault"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// Config is operator-owned configuration; the UI cannot supply executable paths.
type Config struct {
	ADB                 string                       `json:"adb"`
	ADBSHA256           string                       `json:"adb_sha256"`
	Python              string                       `json:"python"`
	PythonSHA256        string                       `json:"python_sha256"`
	PostureScript       string                       `json:"posture_script"`
	PostureSHA256       string                       `json:"posture_sha256"`
	EvidenceRoot        string                       `json:"evidence_root"`
	KeyRoot             string                       `json:"key_root"`
	ConfigPath          string                       `json:"-"`
	ConfigSHA256        string                       `json:"-"`
	PythonSandbox       *process.SandboxConfig       `json:"python_sandbox,omitempty"`
	DiskImageRuntime    *process.PythonRuntime       `json:"disk_image_runtime,omitempty"`
	IOC                 *IOCConfig                   `json:"ioc,omitempty"`
	NativeEngines       []engines.CapturedConfig     `json:"native_engines,omitempty"`
	MVT                 *modules.MVTConfig           `json:"mvt,omitempty"`
	AndroidQF           string                       `json:"androidqf,omitempty"`
	APKSignerRoot       string                       `json:"apk_signer_root,omitempty"`
	APKSignatures       *modules.APKSignatureConfig  `json:"apk_signatures,omitempty"`
	ClamAVRefresh       *ClamAVRefreshConfig         `json:"clamav_refresh,omitempty"`
	YaraRulesUpdate     *YaraRulesUpdateConfig       `json:"yara_rules_update,omitempty"`
	DataRoot            string                       `json:"data_root,omitempty"`
	Sources             []intelligence.ManagedSource `json:"sources,omitempty"`
	Scheduling          *scheduler.Policy            `json:"scheduling,omitempty"`
	DistributionRelease *DistributionRelease         `json:"distribution_release,omitempty"`
}

// DistributionRelease records the last installed, publisher-verified kit.
type DistributionRelease struct {
	Version       string `json:"version"`
	Publisher     string `json:"publisher"`
	ProfileSHA256 string `json:"profile_sha256"`
}

// Service allows a single device session at a time and keeps cancellation scoped.
type Service struct {
	longClamAV           bool
	config               Config
	mu                   sync.Mutex
	running              bool
	updating             bool
	proposal             *SourceReview
	logs                 *auditSnapshot
	logEpoch             uint64
	cancel               context.CancelFunc
	latest               *model.Report
	casePath             string
	savedSignature       string
	savedKeyPath         string
	progress             string
	apkPackageNumber     int
	apkPackageTotal      int
	nativeFileCompleted  int
	nativeOutcomes       map[string]EngineProgress
	nativeFileTotal      int
	nativeAvailableMiB   int
	nativeActive         int
	savedBytesDone       int64
	savedBytesTotal      int64
	tamperBlocked        bool
	integrityLatch       string
	integrityPersistence string
}

// New constructs a service without performing acquisition.
func New(c Config) *Service {
	s := &Service{config: c, progress: "IDLE"}
	path, err := integrityLatchPath(c)
	s.integrityLatch = path
	if err != nil {
		s.tamperBlocked = true
		s.integrityPersistence = "CHECK_FAILED"
		s.progress = "RUNTIME_REVIEW_REQUIRED"
	} else {
		s.integrityBlockedLocked()
	}
	return s
}

// Devices validates configured provenance before enumerating transport state.
func (s *Service) Devices(ctx context.Context) ([]broker.Device, error) {
	s.mu.Lock()
	if s.integrityBlockedLocked() {
		s.mu.Unlock()
		return nil, guard.ErrUntrusted
	}
	adb, hash := s.config.ADB, s.config.ADBSHA256
	s.mu.Unlock()
	b, e := broker.New(adb, hash)
	if e != nil {
		return nil, e
	}
	return b.Devices(ctx)
}

// State returns local progress and the finalized report; private keys and raw artifacts are excluded.
func (s *Service) State() map[string]any {
	return s.StateSince("")
}

// Busy reports whether closing the desktop could interrupt an active service operation.
func (s *Service) Busy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running || s.updating
}

// SetLongClamAV changes a volatile preference only between sessions.
func (s *Service) SetLongClamAV(enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running || s.updating {
		return errors.New("cannot change ClamAV timing during an operation")
	}
	s.longClamAV = enabled
	return nil
}

// Called under s.mu for device acquisition and saved-case analysis.
func (s *Service) analysisContextLocked(parent context.Context) (context.Context, context.CancelFunc) {
	if s.longClamAV {
		parent = process.WithLongClamAV(parent)
	}
	return context.WithCancel(parent)
}

// StateSince avoids retransmitting a complete immutable report the local client already holds.
func (s *Service) StateSince(knownCaseID string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.integrityBlockedLocked()
	state := map[string]any{"running": s.running || s.updating, "progress": s.progress, "case_path": s.casePath, "has_report": s.latest != nil, "case_id": "", "integrity_blocked": s.tamperBlocked, "integrity_persistence": s.integrityPersistence}
	for _, engine := range s.config.NativeEngines {
		if engine.Kind == "clamav" {
			state["long_clamav"] = s.longClamAV
			if offer := s.followupLocked(); offer.Mode != "" {
				state["clamav_followup"] = offer
			}
			break
		}
	}
	if s.running && s.progress == "ACQUISITION_APK" && s.apkPackageNumber > 0 {
		state["apk_package_number"] = s.apkPackageNumber
		state["apk_package_total"] = s.apkPackageTotal
	}
	if s.running && (s.progress == "ANALYSIS_NATIVE_SCHEDULED" || s.progress == "RESOURCE_BACKPRESSURE_NATIVE") && s.nativeAvailableMiB > 0 {
		state["native_available_mib"] = s.nativeAvailableMiB
		state["native_active"] = s.nativeActive
	}
	if s.running && (s.progress == "ANALYSIS_NATIVE_SCHEDULED" || s.progress == "RESOURCE_BACKPRESSURE_NATIVE") && s.nativeFileTotal > 0 {
		state["native_file_completed"] = s.nativeFileCompleted
		state["native_file_total"] = s.nativeFileTotal
		if len(s.nativeOutcomes) > 0 {
			snapshot := make(map[string]EngineProgress, len(s.nativeOutcomes))
			for k, v := range s.nativeOutcomes {
				snapshot[k] = v
			}
			state["native_outcomes"] = snapshot
		}
	}
	if s.running && (s.progress == "SAVING_ANDROIDQF" || s.progress == "SAVING_ANDROIDQF_ZIP" || s.progress == "VERIFYING_ANDROIDQF") && s.savedBytesTotal > 0 {
		state["saved_bytes_done"] = s.savedBytesDone
		state["saved_bytes_total"] = s.savedBytesTotal
	}
	if s.config.AndroidQF != "" && s.config.PythonSandbox != nil && process.AndroidQFSupported() {
		state["androidqf_metadata"] = true
	}
	if s.config.ADB == "" && s.config.Python == "" && s.config.IOC == nil && len(s.config.NativeEngines) == 0 && s.config.MVT == nil && s.config.APKSignatures == nil {
		state["workspace_mode"] = "STORAGE_ONLY"
	}
	if s.latest == nil {
		state["report"] = nil
	} else {
		state["case_id"] = s.latest.CaseID
		if s.tamperBlocked && s.savedSignature == "" {
			for _, check := range s.latest.Checks {
				if check.ID == "runtime-file-integrity" && (check.Status == "FAILED" || check.Status == "BLOCKED") {
					state["integrity_failure_reason"] = check.Reason
					break
				}
			}
		}
		if knownCaseID == "" || knownCaseID != s.latest.CaseID {
			state["report"] = s.latest
		}
	}
	return state
}

// Cancel stops new work; already acquired artifacts remain in the case.
func (s *Service) Cancel() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
}

// progressTo publishes acquisition progress without logging raw device content.
func (s *Service) progressTo(value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tamperBlocked {
		s.progress = "RUNTIME_REVIEW_REQUIRED"
	} else {
		s.progress = value
	}
}

// Run requires explicit consent at its public boundary and rejects duplicate sessions.
func (s *Service) Run(parent context.Context, serial string, consent, highRisk bool) (*model.Report, error) {
	return s.run(parent, serial, consent, false, false, highRisk)
}

// RunExtended requires separate consent for settings, processes and private logs.
func (s *Service) RunExtended(parent context.Context, serial string, consent, extendedConsent, highRisk bool) (*model.Report, error) {
	if !extendedConsent {
		return nil, errors.New("extended settings, process and log acquisition consent required")
	}
	return s.run(parent, serial, consent, true, false, highRisk)
}

// RunDeep adds separately consented package-code acquisition to the fixed reads.
func (s *Service) RunDeep(parent context.Context, serial string, consent, extendedConsent, apkConsent, highRisk bool) (*model.Report, error) {
	if !extendedConsent || !apkConsent {
		return nil, errors.New("extended metadata and APK acquisition consent required")
	}
	return s.run(parent, serial, consent, true, true, highRisk)
}

func (s *Service) run(parent context.Context, serial string, consent, extended, apks, highRisk bool) (*model.Report, error) {
	if !consent {
		return nil, errors.New("informed read-only ADB acquisition consent required")
	}
	s.mu.Lock()
	if s.integrityBlockedLocked() {
		s.mu.Unlock()
		return nil, guard.ErrUntrusted
	}
	if s.running || s.updating {
		s.mu.Unlock()
		return nil, errors.New("an investigation is already running")
	}
	ctx, cancel := s.analysisContextLocked(parent)
	s.running = true
	s.cancel = cancel
	s.progress = "STARTING"
	s.nativeOutcomes = nil
	s.nativeFileCompleted, s.nativeFileTotal, s.nativeActive, s.nativeAvailableMiB = 0, 0, 0, 0
	s.mu.Unlock()
	defer func() { cancel(); s.mu.Lock(); s.running = false; s.cancel = nil; s.mu.Unlock() }()
	unlockConfig, e := configuration.Hold(ctx, s.config.ConfigPath, s.config.ConfigSHA256)
	if e != nil {
		return nil, e
	}
	defer unlockConfig()
	if e := checkRequiredModules(ctx, s.config); e != nil {
		return nil, e
	}
	s.mu.Lock()
	s.latest = nil
	s.savedSignature = ""
	s.savedKeyPath = ""
	s.mu.Unlock()
	postureConfigured := s.config.PostureScript != "" || s.config.PostureSHA256 != ""
	pythonConfigured := s.config.Python != "" || s.config.PythonSHA256 != ""
	if (pythonConfigured || postureConfigured || s.config.IOC != nil || s.config.MVT != nil) && (s.config.Python == "" || s.config.PythonSHA256 == "") {
		return nil, errors.New("Python enrollment requires an interpreter path and SHA-256 pin")
	}
	if postureConfigured && (s.config.PostureScript == "" || s.config.PostureSHA256 == "") {
		return nil, errors.New("Android posture enrollment requires a script path and SHA-256 pin")
	}
	b, e := broker.New(s.config.ADB, s.config.ADBSHA256)
	if e != nil {
		return nil, e
	}
	devices, e := b.Devices(ctx)
	if e != nil {
		return nil, e
	}
	found := false
	for _, d := range devices {
		if d.Serial == serial && d.State == "device" {
			found = true
		}
	}
	if !found {
		return nil, errors.New("selected device is not authorized and available")
	}
	v, e := vault.New(s.config.EvidenceRoot, s.config.KeyRoot)
	if e != nil {
		return nil, e
	}
	s.mu.Lock()
	s.casePath = v.Root
	s.mu.Unlock()
	// Every working event is encrypted before its first filesystem write.
	auditPath := filepath.Join(v.Root, "audit.pending")
	log, e := v.NewAuditLog()
	if e != nil {
		return nil, e
	}
	defer log.Close()
	if e = log.Append("session", v.ID, "STARTED"); e != nil {
		return nil, e
	}
	acquisition := &model.Acquisition{
		Method:          "ADB_READ_ONLY",
		ReadOnlyConsent: consent,
		SideEffects:     "ADB queries may create OS-generated logs and alter timing.",
	}
	if extended {
		acquisition.Method = "ADB_READ_ONLY_V2"
		acquisition.ExtendedConsent = true
		acquisition.APKConsent = apks
		if apks {
			acquisition.Method = "ADB_READ_ONLY_V3"
		}
	}
	var sourceUseError error
	if source := s.config.IOC; source != nil {
		release, err := updates.HoldSource(ctx, source.Database.StoreRoot)
		if err != nil {
			sourceUseError = err
		} else {
			defer release()
		}
	}
	var loadedIOC database.VerifiedIOC
	var iocError error = sourceUseError
	if s.config.IOC != nil && sourceUseError == nil {
		loadedIOC, iocError = database.LoadIOC(ctx, s.config.IOC.Database, time.Now().UTC())
	}
	baseline := map[string]string{s.config.ADB: s.config.ADBSHA256}
	for _, pin := range broker.RequiredRuntimePins(s.config.ADB, s.config.ADBSHA256) {
		baseline[pin.Path] = pin.SHA256
	}
	if pythonConfigured {
		baseline[s.config.Python] = s.config.PythonSHA256
	}
	if postureConfigured {
		baseline[s.config.PostureScript] = s.config.PostureSHA256
	}
	if s.config.APKSignatures != nil && s.config.APKSignerRoot != "" {
		for _, pin := range process.APKSignerPins(s.config.APKSignerRoot) {
			baseline[pin[0]] = pin[1]
		}
	}
	seenNative := map[string]bool{}
	for _, engine := range s.config.NativeEngines {
		if (engine.Kind != "yara" && engine.Kind != "clamav" && engine.Kind != "yara-x") || seenNative[engine.Kind] {
			return nil, errors.New("native engine enrollment must contain unique approved kinds")
		}
		seenNative[engine.Kind] = true
		binary := process.YaraScannerPath(engine.YaraExecutable)
		if engine.Kind == "clamav" {
			binary = process.ClamAVScannerPath(engine.ClamAVRuntime)
			if engine.ClamAVRuntime != "" {
				for _, library := range process.ClamAVVendorFiles()[1:] {
					baseline[filepath.Join(engine.ClamAVRuntime, library.Name)] = library.SHA256
				}
			}
		}
		if engine.Kind == "yara-x" {
			binary = engine.Python
			baseline[engine.Script] = engine.ScriptSHA256
			baseline[engine.Runtime.Archive] = engine.Runtime.SHA256
		}
		baseline[binary] = engine.ExecutableSHA256
		baseline[engine.RulesPath] = engine.RulesSHA256
		for _, rule := range engine.AdditionalRules {
			baseline[rule.Path] = rule.SHA256
		}
	}
	if profile := s.config.PythonSandbox; profile != nil {
		baseline["/usr/bin/bwrap"] = profile.BubblewrapSHA256
		baseline["/usr/bin/prlimit"] = profile.PrlimitSHA256
	}
	if protectedModulesRequired() {
		baseline[clamCertPath] = s.config.ClamAVRefresh.VendorCertSHA256
	}
	if config := s.config.MVT; config != nil {
		baseline[config.Script] = config.SHA256
		baseline[config.Runtime.Archive] = config.Runtime.SHA256
	}
	if config := s.config.APKSignatures; apks && config != nil && s.config.PythonSandbox != nil && config.ReviewedScript() {
		baseline[config.Script] = config.SHA256
		baseline[config.Runtime.Archive] = config.Runtime.SHA256
	}
	if source := s.config.IOC; source != nil {
		baseline[source.Script] = source.SHA256
		statePath := filepath.Join(source.Database.StoreRoot, "state.json")
		if hash, err := broker.Digest(statePath); err == nil && iocError == nil {
			baseline[statePath] = hash
			baseline[filepath.Join(source.Database.StoreRoot, "blob-"+loadedIOC.Activation.SHA256+".bin")] = loadedIOC.Activation.SHA256
		}
	}
	if s.config.ConfigPath != "" {
		baseline[s.config.ConfigPath] = s.config.ConfigSHA256
	}
	if executable, err := os.Executable(); err == nil {
		if hash, err := broker.Digest(executable); err == nil {
			baseline[executable] = hash
		}
	}
	monitor, e := guard.NewContext(ctx, baseline)
	if e == nil {
		e = monitor.StartEvents(ctx)
	}
	if monitor != nil {
		defer monitor.StopEvents()
	}
	if e != nil && ctx.Err() != nil && !errors.Is(e, guard.ErrUntrusted) {
		return nil, ctx.Err()
	}
	if e != nil {
		s.latchIntegrityFailure()
		cancel()
		r := &model.Report{Schema: 1, Version: buildinfo.Version, CaseID: v.ID, Started: time.Now().UTC(), Device: map[string]string{"serial": serial}, HighRisk: highRisk, Host: map[string]any{"trust": "UNKNOWN"}, Acquisition: acquisition, Findings: []model.Finding{}, Checks: []model.Check{}, Limitations: []string{"Runtime integrity preflight rejected before device acquisition. No host safety or full-device claim is made."}}
		for _, op := range acquisitionOperations(extended) {
			r.Checks = append(r.Checks, model.Check{ID: string(op), Status: "NOT_RUN", Reason: "Integrity preflight rejected; no acquisition issued", Tool: "guard-guard"})
		}
		s.recordIntegrityPersistence(r)
		if err := recordRuntimeIntegrity(v, r, log, monitor, e); err != nil {
			return nil, err
		}
		if err := finalizeCase(v, r, log, auditPath, "session"); err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.latest = r
		s.mu.Unlock()
		return r, guard.ErrUntrusted
	}
	monitorContext, stopMonitor := context.WithCancel(ctx)
	monitorDone := make(chan struct{})
	var tampered atomic.Bool
	go func() {
		defer close(monitorDone)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-monitorContext.Done():
				return
			case <-monitor.Failed():
				tampered.Store(true)
				s.latchIntegrityFailure()
				cancel()
				return
			case <-ticker.C:
				if err := s.checkRuntimeIntegrity(monitorContext, monitor); err != nil && monitorContext.Err() == nil {
					tampered.Store(true)
					s.latchIntegrityFailure()
					cancel()
					return
				}
			}
		}
	}()
	defer func() { stopMonitor(); <-monitorDone }()
	r := &model.Report{Schema: 1, Version: buildinfo.Version, CaseID: v.ID, Started: time.Now().UTC(), Device: map[string]string{"serial": serial}, HighRisk: highRisk, Acquisition: acquisition, Checks: []model.Check{}, Findings: []model.Finding{}, Limitations: []string{
		"A negative scan cannot exclude Pegasus or other advanced spyware.",
		"Rootless ADB cannot access the full filesystem, firmware or baseband.",
		"Encrypted evidence keys are held separately. Windows permissions require an owner-restricted storage directory.",
		"OS sandbox scope is reported separately. Kernel and trusted runtime vulnerabilities remain outside in-application attestation.",
	}}
	s.progressTo("HOST_ASSESSMENT")
	r.Host = host.Assess(ctx)
	r.Checks = append(r.Checks, model.Check{ID: "host-attestation", Status: "INCONCLUSIVE", Reason: "Basic host observations only; independent trust anchor unavailable", Tool: "guard-host/0.1"})
	artifacts := map[string]string{}
	artifactHashes := map[string]string{}
	nativeArtifacts := map[string][]byte{}
	for _, op := range policy.Operations() {
		s.progressTo(string(op))
		check := model.Check{ID: string(op), Status: "NOT_RUN", Tool: "adb-pinned-sha256:" + s.config.ADBSHA256}
		if err := s.checkRuntimeIntegrity(context.Background(), monitor); err != nil {
			tampered.Store(true)
			s.latchIntegrityFailure()
			cancel()
		}
		if ctx.Err() != nil {
			check.Reason = "Session cancelled; acquisition not issued"
			r.Checks = append(r.Checks, check)
			continue
		}
		if e = log.Append("acquisition", string(op), "STARTED"); e != nil {
			b.Stop()
			return nil, e
		}
		started := time.Now().UTC()
		out := b.Read(ctx, serial, op)
		finished := time.Now().UTC()
		check.Started, check.Finished = &started, &finished
		check.Status, check.Reason = classifyADBRead(out)
		check.Artifact = string(op) + ".txt"
		if e = v.Put(check.Artifact, out.Output); e != nil {
			b.Stop()
			return nil, e
		}
		sum := sha256.Sum256(out.Output)
		check.ArtifactSHA256 = hex.EncodeToString(sum[:])
		if check.Status == "COMPLETED" {
			if len(s.config.NativeEngines) > 0 {
				nativeArtifacts[check.Artifact] = out.Output
			}
			artifacts[string(op)] = string(out.Output)
			artifactHashes[string(op)] = check.ArtifactSHA256
		}
		if e = log.Append("acquisition", string(op), check.Status); e != nil {
			b.Stop()
			return nil, e
		}
		r.Checks = append(r.Checks, check)
	}

	if extended {
		e = s.collectExtended(ctx, serial, b, v, r, log, artifacts, artifactHashes, func() {
			if err := s.checkRuntimeIntegrity(context.Background(), monitor); err != nil {
				tampered.Store(true)
				s.latchIntegrityFailure()
				cancel()
			}
		})
		if e != nil {
			return nil, e
		}
	}
	var captured *apkCapture
	if apks {
		captured, e = s.collectAPKs(ctx, serial, b, v, r, log, artifacts["packages"], func() {
			// The active event/periodic monitor guards enrolled dependencies. The
			// serialized broker verifies ADB immediately before every APK request.
			select {
			case <-monitor.Failed():
				tampered.Store(true)
				s.latchIntegrityFailure()
				cancel()
			default:
			}
		})
		if e != nil {
			return nil, e
		}
	}

	s.progressTo("ANALYSIS")
	settings, e := s.analyzePosture(ctx, r, v, artifacts, artifactHashes)
	if e != nil {
		return nil, e
	}
	if e = recordAndroidInstallSources(ctx, r, v, log, artifacts); e != nil {
		return nil, e
	}
	if captured != nil && len(captured.Files) > 0 && ctx.Err() == nil {
		s.progressTo("ANALYSIS_APK_SIGNATURES")
	}
	if e = analyzeAPKSignatures(ctx, s.config, r, v, log, "package-signatures", capturedAPKSignatureInputs(captured), captured.preservedAllAPKs()); e != nil {
		return nil, e
	}
	if e = s.analyzeIOC(ctx, r, v, log, artifacts, artifactHashes, settings, loadedIOC, iocError, captured, extended, apks); e != nil {
		return nil, e
	}
	if e = s.analyzeMVT(ctx, r, v, log, artifacts, loadedIOC, iocError, mvtAPKFiles(captured)); e != nil {
		return nil, e
	}
	if extended {
		e = s.analyzePreservedNative(ctx, r, v, log, artifacts, captured, apks)
	} else {
		e = s.analyzeNative(ctx, r, v, log, nativeArtifacts)
	}
	if e != nil {
		return nil, e
	}
	for _, id := range []string{"androidqf", "certificate-store", "firmware", "baseband", "ios-backup", "runtime-os-telemetry"} {
		r.Checks = append(r.Checks, model.Check{ID: id, Status: "NOT_AVAILABLE", Reason: "Not integrated or verified for this session; no detection claim", Tool: id})
	}
	stopMonitor()
	<-monitorDone
	if err := s.checkRuntimeIntegrity(context.Background(), monitor); err != nil {
		tampered.Store(true)
		s.latchIntegrityFailure()
	}
	if err := monitor.StopEvents(); err != nil {
		tampered.Store(true)
		s.latchIntegrityFailure()
	}
	if tampered.Load() {
		r.Host["trust"] = "TAMPERING_SUSPECTED"
		if e = log.Append("tampering", v.ID, "TAMPERING_SUSPECTED"); e != nil {
			return nil, e
		}
	}
	s.recordIntegrityPersistence(r)
	if e = recordRuntimeIntegrity(v, r, log, monitor, nil); e != nil {
		return nil, e
	}
	if e = finalizeCase(v, r, log, auditPath, "session"); e != nil {
		return nil, e
	}
	s.mu.Lock()
	s.latest = r
	if s.tamperBlocked {
		s.progress = "RUNTIME_REVIEW_REQUIRED"
	} else {
		s.progress = "FINISHED"
	}
	s.mu.Unlock()
	if tampered.Load() {
		return r, guard.ErrUntrusted
	}
	return r, nil
}

// Export produces a complete encrypted case package and refuses incomplete manifests.
func (s *Service) Export(destination string) error {
	_, err := s.ExportCaseUsing(context.Background(), func(string) (string, error) { return destination, nil })
	return err
}
