package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/buildinfo"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/host"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/policy"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/storage"
	"github.com/earendel-dev/guard/core/vault"
)

// Reanalyze creates a distinct complete encrypted derivative case. It never opens ADB.
// Source files and owner keys are retained unchanged; all original artifacts are preserved.
func Reanalyze(parent context.Context, config Config, sourceRoot, keyPath string) (*model.Report, string, error) {
	return runGuardedOffline(parent, config, "OFFLINE_REANALYSIS", func(ctx context.Context) (*model.Report, string, error) {
		return reanalyze(ctx, config, sourceRoot, keyPath)
	}, sourceRoot)
}

func reanalyze(ctx context.Context, config Config, sourceRoot, keyPath string) (result *model.Report, resultPath string, resultError error) {
	return New(config).reanalyzeSaved(ctx, config, sourceRoot, keyPath)
}

// Preserve the desktop session's progress sink during offline replay.
func (s *Service) reanalyzeSaved(ctx context.Context, config Config, sourceRoot, keyPath string) (result *model.Report, resultPath string, resultError error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	canonicalSource, err := filepath.EvalSymlinks(sourceRoot)
	if err != nil {
		return nil, "", err
	}
	sourceRoot, err = filepath.Abs(canonicalSource)
	if err != nil {
		return nil, "", err
	}
	for _, destination := range []*string{&config.EvidenceRoot, &config.KeyRoot} {
		resolved, e := resolveDestination(*destination)
		if e != nil {
			return nil, "", e
		}
		rel, e := filepath.Rel(sourceRoot, resolved)
		if e == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return nil, "", errors.New("derivative storage must be outside the immutable source case")
		}
		*destination = resolved
	}
	seen := map[string]bool{}
	for _, engine := range config.NativeEngines {
		if (engine.Kind != "yara" && engine.Kind != "clamav" && engine.Kind != "yara-x") || seen[engine.Kind] {
			return nil, "", errors.New("invalid or duplicate native engine enrollment")
		}
		seen[engine.Kind] = true
	}
	initial, err := vault.VerifyContext(ctx, sourceRoot)
	if err != nil {
		return nil, "", err
	}
	source, err := vault.OpenContext(ctx, sourceRoot, keyPath)
	if err != nil {
		return nil, "", err
	}
	const standardReplayLimit = 512 << 20
	total := int64(0)
	var maxTotal int64 = standardReplayLimit
	hasAPKInventory := false
	hasExpandedImport := false
	hasIOSBackup := false
	hasEncryptedIOSBackup := false
	hasIOSFilesystem := false
	hasDiskFiles := false
	for _, entry := range source.Entries {
		if entry.Size < 0 || entry.Size > 32<<20 {
			return nil, "", errors.New("invalid source artifact size")
		}
		total += int64(entry.Size)
		if entry.Name == "ios.import.json" {
			hasIOSBackup = true
			hasExpandedImport = true
			maxTotal = max(maxTotal, vault.MaxChunkedCaseBytes+standardReplayLimit)
		}
		if entry.Name == encryptedIOSInventory {
			hasEncryptedIOSBackup = true
		}
		if entry.Name == "samsung.import.json" {
			hasExpandedImport = true
			maxTotal = max(maxTotal, acquisition.AndroidQFFolderLimit+standardReplayLimit)
		}
		if entry.Name == "androidqf.import.json" {
			hasExpandedImport = true
			maxTotal = max(maxTotal, acquisition.AndroidQFFolderLimit+standardReplayLimit)
		}
		if entry.Name == "apk.inventory.json" {
			hasAPKInventory = true
		}
		if entry.Name == "ios-filesystem.import.json" {
			hasIOSFilesystem = true
			hasExpandedImport = true
			maxTotal = max(maxTotal, vault.MaxChunkedCaseBytes+standardReplayLimit)
		}
		if entry.Name == "disk-image.files.json" {
			hasDiskFiles = true
		}
	}
	var originalChunks map[string]bool
	diskImage, rawChunks, err := savedDiskImageReplay(source)
	if err != nil {
		return nil, "", err
	}
	if diskImage != nil {
		maxTotal = max(maxTotal, diskImage.Size+standardReplayLimit)
		if hasDiskFiles {
			maxTotal = max(maxTotal, vault.MaxChunkedCaseBytes+standardReplayLimit)
		}
		originalChunks = rawChunks
	}

	if hasIOSFilesystem && diskImage == nil {
		size, chunks, err := largeIOSZIPReplaySize(source)
		if err != nil {
			return nil, "", err
		}
		maxTotal = max(maxTotal, size+standardReplayLimit)
		originalChunks = chunks
	}
	if hasIOSBackup && diskImage != nil {
		return nil, "", errors.New("ambiguous disk image and logical backup indexes")
	}
	if hasIOSBackup || hasIOSFilesystem && diskImage == nil && len(originalChunks) == 0 {
		inventory := "ios.import.json"
		if !hasIOSBackup {
			inventory = "ios-filesystem.import.json"
		}
		if hasEncryptedIOSBackup {
			inventory = encryptedIOSInventory
		}
		sourceZIP, err := originalIOSZIPChunks(source, inventory)
		if err != nil {
			return nil, "", err
		}
		if len(sourceZIP) > 0 {
			originalChunks = sourceZIP
		}
	}
	expandedAPKReplay := false
	if total > maxTotal && hasAPKInventory {
		capture, err := readAPKCapture(source, "apk.inventory.json")
		if err != nil {
			return nil, "", err
		}
		expandedAPKReplay = capture.Schema == apkCaptureSchema
	}
	if total > maxTotal && !expandedAPKReplay {
		return nil, "", fmt.Errorf("source exceeds %d MiB offline reanalysis limit; no artifacts omitted", maxTotal>>20)
	}
	manifestBytes, err := integrity.ReadFileBounded(filepath.Join(sourceRoot, "manifest.json"), vault.MaxManifestBytes)
	if err != nil {
		return nil, "", err
	}
	var manifest vault.Manifest
	if err = json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, "", err
	}
	if manifest.CaseID != source.ID || manifest.Signature != initial.Signature {
		return nil, "", errors.New("source manifest changed")
	}
	// Pin the exact inventory used by Open, including the plaintext digests checked below.
	entries, _ := json.Marshal(source.Entries)
	currentEntries, _ := json.Marshal(manifest.Entries)
	if string(entries) != string(currentEntries) {
		return nil, "", errors.New("source inventory changed")
	}
	reportBytes, err := source.Read("report.json")
	if err != nil {
		return nil, "", err
	}
	reportSum := sha256.Sum256(reportBytes)
	reportVerified := false
	for _, entry := range source.Entries {
		if entry.Name == "report.json" && entry.Size == len(reportBytes) && entry.SHA256 == hex.EncodeToString(reportSum[:]) {
			reportVerified = true
		}
	}
	if !reportVerified {
		return nil, "", errors.New("source report plaintext digest mismatch")
	}
	var previous model.Report
	if len(reportBytes) > 32<<20 || json.Unmarshal(reportBytes, &previous) != nil || previous.CaseID != source.ID || previous.Schema != 1 {
		return nil, "", errors.New("invalid source report")
	}
	if previous.Device == nil {
		previous.Device = map[string]string{}
	}
	v, err := vault.New(config.EvidenceRoot, config.KeyRoot)
	if err != nil {
		return nil, "", err
	}
	path := v.Root
	fail := func(e error) (*model.Report, string, error) { return nil, path, e }
	if expandedAPKReplay || len(originalChunks) != 0 || hasExpandedImport && total > standardReplayLimit {
		available, err := storage.AvailableBytes(path)
		if err != nil || available < uint64(total)+uint64(len(source.Entries))*4096+apkFinalizationReserve {
			return fail(errors.New("insufficient verified case storage for the full derivative"))
		}
	}
	logPath := filepath.Join(path, "audit.pending")
	log, err := v.NewAuditLog()
	if err != nil {
		return fail(err)
	}
	defer log.Close()
	defer func() { finalizeOfflineTamper(ctx, v, log, logPath, &result, &resultPath, &resultError) }()
	if err = log.Append("offline-reanalysis", source.ID, "STARTED"); err != nil {
		return fail(err)
	}
	artifacts := map[string][]byte{}
	text := map[string]string{}
	hashes := map[string]string{}
	eligible := map[string]model.Check{}
	conflictingDigests := map[string]string{}
	for _, op := range append(policy.Operations(), policy.ExtendedOperations()...) {
		count := 0
		for _, check := range previous.Checks {
			if check.ID == string(op) {
				count++
				if check.Status == "COMPLETED" && check.Artifact == string(op)+".txt" {
					eligible[check.Artifact] = check
				}
			}
		}
		if count > 1 {
			return fail(errors.New("ambiguous source acquisition coverage"))
		}
	}
	fallback, fallbackErr := mvtFallbackSource(&previous)
	if fallbackErr != nil {
		return fail(fallbackErr)
	}
	mapping := map[string]string{}
	preservationComplete := false
	if err = v.Put("source.manifest.json", manifestBytes); err != nil {
		return fail(err)
	}
	manifestDigest := fmt.Sprintf("%x", sha256.Sum256(manifestBytes))
	r := &model.Report{Schema: 1, Version: buildinfo.Version, CaseID: v.ID, Started: time.Now().UTC(), Device: previous.Device, HighRisk: previous.HighRisk, Host: map[string]any{"trust": "UNKNOWN"}, Findings: []model.Finding{}, Checks: []model.Check{
		{ID: "source-case-integrity", Status: "PARTIAL", Reason: "Only the source artifacts listed in the interrupted copy mapping were verified and preserved", Tool: "guard-vault"},
		{ID: "new-device-acquisition", Status: "NOT_RUN", Reason: "Offline reanalysis of historical data only; device state and previous findings were not refreshed", Tool: "guard-offline"},
	}, Limitations: []string{"Offline derivative case; historical acquisition limitations still apply. Public indicators and captured metadata cannot exclude advanced spyware. Missing engines remain unavailable. No original clean conclusion is inherited."}}
	if scope := offlineScope(ctx); scope != nil {
		scope.report = r
	}
	defer func() {
		scope := offlineScope(ctx)
		if scope != nil {
			scope.stopAndCheck()
			if scope.recorded {
				return
			}
		}
		cancellation := ctx.Err()
		tampered := scope != nil && scope.tampered.Load()
		interruptedCopy := !preservationComplete && cancellation != nil && errors.Is(resultError, cancellation)
		if tampered || interruptedCopy {
			const interrupted = "source.interrupted.provenance.json"
			raw, e := json.Marshal(map[string]any{"schema": 1, "source_case_id": source.ID, "source_manifest_sha256": manifestDigest, "artifact_mapping": mapping, "complete_source_preserved": preservationComplete, "note": "Mapping records every original copied before interruption. Completeness reflects finished source-inventory verification, not independent host trust; exact original manifest is retained separately."})
			if e == nil {
				e = v.Put(interrupted, raw)
			}
			if e != nil {
				resultError = errors.Join(resultError, e)
				return
			}
			if !preservationComplete {
				r.Checks[0].Artifact, r.Checks[0].ArtifactSHA256 = interrupted, fmt.Sprintf("%x", sha256.Sum256(raw))
			}
		}
		finalizeOfflineCancellation(ctx, v, r, log, logPath, &result, &resultPath, &resultError)
	}()
	for i, entry := range source.Entries {
		if err = ctx.Err(); err != nil {
			return fail(err)
		}
		data, e := source.Read(entry.Name)
		if e != nil {
			return fail(e)
		}
		sum := sha256.Sum256(data)
		if len(data) != entry.Size || hex.EncodeToString(sum[:]) != entry.SHA256 {
			return fail(errors.New("source plaintext inventory mismatch"))
		}
		stored := fmt.Sprintf("source.%04d.bin", i)
		if originalChunks[entry.Name] {
			stored = entry.Name
		}
		if err = v.Put(stored, data); err != nil {
			return fail(err)
		}
		mapping[entry.Name] = stored
		if historical, ok := eligible[entry.Name]; ok {
			if historical.ArtifactSHA256 != "" && historical.ArtifactSHA256 != entry.SHA256 {
				conflictingDigests[entry.Name] = entry.SHA256
				continue
			}
			if len(data) > 8<<20 {
				return fail(errors.New("source acquisition exceeds captured-artifact limit"))
			}
			if status, _ := classifyADBRead(process.Result{Output: data}); status != "COMPLETED" {
				continue
			}
			if err = v.Put(entry.Name, data); err != nil {
				return fail(err)
			}
			artifacts[entry.Name] = data
			op := entry.Name[:len(entry.Name)-4]
			text[op], hashes[op] = string(data), hex.EncodeToString(sum[:])
		}
	}
	verified, err := vault.VerifyContext(ctx, sourceRoot)
	if err != nil {
		return fail(err)
	}
	if verified.Signature != manifest.Signature {
		return fail(errors.New("source changed during reanalysis"))
	}
	provenance, _ := json.Marshal(map[string]any{"schema": 1, "source_case_id": source.ID, "source_manifest_sha256": manifestDigest, "artifact_mapping": mapping, "note": "Embedded signature establishes consistency; source publisher identity is not independently attested. No new device acquisition occurred."})
	if err = v.Put("source.provenance.json", provenance); err != nil {
		return fail(err)
	}
	preservationComplete = true
	r.Checks[0].Status = "COMPLETED"
	r.Checks[0].Reason = "Owner key, signed inventory and every plaintext digest verified; all source artifacts preserved"
	r.Checks[0].Artifact, r.Checks[0].ArtifactSHA256 = "source.provenance.json", fmt.Sprintf("%x", sha256.Sum256(provenance))
	r.Limitations = append(r.Limitations, "All original artifacts and the original report are preserved through source.provenance.json.")
	if err = ctx.Err(); err != nil {
		return fail(err)
	}
	r.Host = host.Assess(ctx)
	_, androidImport := mapping["androidqf.import.json"]
	_, iosImport := mapping["ios.import.json"]
	_, iosFilesystemImport := mapping["ios-filesystem.import.json"]
	_, bugreportImport := mapping["bugreport.import.json"]
	_, intrusionImport := mapping["intrusion.import.json"]
	_, samsungImport := mapping["samsung.import.json"]
	if androidImport || iosImport || iosFilesystemImport && diskImage == nil || bugreportImport || intrusionImport || samsungImport {
		if err = replayImportedCase(ctx, config, r, v, log, mapping); err != nil {
			return fail(err)
		}
		if err = ctx.Err(); err != nil {
			return fail(err)
		}
		if err = finalizeOffline(ctx, v, r, log, logPath); err != nil {
			return fail(err)
		}
		return r, path, nil
	}
	if diskImage != nil && previous.Acquisition != nil && previous.Acquisition.Method == diskImageAnalysisMethod {
		raw, err := json.Marshal(diskImage)
		if err != nil {
			return fail(err)
		}
		if err = v.Put("backup.json", raw); err != nil {
			return fail(err)
		}
		r.Acquisition = &model.Acquisition{Method: diskImageAnalysisMethod, SideEffects: "Offline analysis of the verified image preserved in the source case.",
			Saved: &model.SavedInput{Format: vault.DiskImage, Inventory: "backup.json", PreservedFiles: 1, PreservedBytes: diskImage.Size, OriginalSHA256: diskImage.SHA256, Complete: true}}
		r.Limitations = append(r.Limitations, "Raw byte scanning and supported filesystem checks have separate results. Encrypted content, deleted files and live phone state remain outside this check.")
		r.Checks = append(r.Checks, model.Check{ID: "backup-content-analysis", Status: "NOT_RUN", Tool: "guard-backup"})
		if err = recordDiskImageInventory(ctx, v, r, log, *diskImage); err != nil {
			return fail(err)
		}
		if err = scanDiskImageFiles(ctx, config, v, r, log, *diskImage); err != nil {
			return fail(err)
		}
		if err = scanDiskImageBytes(ctx, config, v, r, log, *diskImage, fmt.Sprintf("%x", sha256.Sum256(raw))); err != nil {
			return fail(err)
		}
		if err = finalizeOffline(ctx, v, r, log, logPath); err != nil {
			return fail(err)
		}
		return r, path, nil
	}
	diagnosticSource := previous.Acquisition != nil && previous.Acquisition.Saved != nil && previous.Acquisition.Saved.Format == vault.IOSDiagnosticArchive
	if handled, err := replayDiagnosticArchive(ctx, v, r, log, mapping, diagnosticSource); handled {
		if err != nil {
			return fail(err)
		}
		if err = ctx.Err(); err != nil {
			return fail(err)
		}
		if err = finalizeOffline(ctx, v, r, log, logPath); err != nil {
			return fail(err)
		}
		return r, path, nil
	}
	for _, op := range append(policy.Operations(), policy.ExtendedOperations()...) {
		check := model.Check{ID: string(op), Status: "NOT_AVAILABLE", Reason: "No complete authenticated historical artifact available; acquisition was not retried", Tool: "guard-offline"}
		artifact := string(op) + ".txt"
		if _, ok := artifacts[artifact]; ok {
			check.Status = "COMPLETED"
			check.Artifact = artifact
			check.ArtifactSHA256 = hashes[string(op)]
			historical := eligible[check.Artifact]
			check.Started, check.Finished = historical.Started, historical.Finished
			check.Reason = "Authenticated historical captured bytes copied unchanged; no new device command"
		} else if digest, ok := conflictingDigests[artifact]; ok {
			check.Status = "INCONCLUSIVE"
			check.Artifact, check.ArtifactSHA256 = mapping[artifact], digest
			check.Reason = "The historical report digest differs from the preserved bytes. The original was retained outside the analysis inputs."
		}
		r.Checks = append(r.Checks, check)
	}
	if fallback != nil {
		data, err := v.ReadVerified(mapping[fallback.Artifact])
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != fallback.ArtifactSHA256 {
			return fail(errors.Join(err, errors.New("historical alternative package inventory did not match its signed acquisition check")))
		}
		if err := v.Put(fallback.Artifact, data); err != nil {
			return fail(err)
		}
		r.Checks = append(r.Checks, *fallback)
	}
	captured, err := replayAPKs(ctx, v, r, mapping)
	if err != nil {
		return fail(err)
	}
	if captured != nil {
		if err := replayAPKPackageCoverage(v, r, &previous, mapping); err != nil {
			return fail(err)
		}
	}
	settings, err := s.analyzePosture(ctx, r, v, text, hashes)
	if err != nil {
		return fail(err)
	}
	if err = recordAndroidInstallSources(ctx, r, v, log, text); err != nil {
		return fail(err)
	}
	var loaded database.VerifiedIOC
	var loadError error
	if config.IOC != nil {
		var release func()
		loaded, release, loadError = loadHeldIOC(ctx, config.IOC.Database)
		defer release()
	}
	extendedReplay := replayExtended(text, previous.Acquisition, captured)
	apkRequested := previous.Acquisition != nil && previous.Acquisition.APKConsent
	if captured != nil && len(captured.Files) > 0 && ctx.Err() == nil {
		s.progressTo("ANALYSIS_APK_SIGNATURES")
	}
	if err = analyzeAPKSignatures(ctx, config, r, v, log, "package-signatures", capturedAPKSignatureInputs(captured), captured.preservedAllAPKs()); err != nil {
		return fail(err)
	}
	if err = s.analyzeIOC(ctx, r, v, log, text, hashes, settings, loaded, loadError, captured, extendedReplay, apkRequested); err != nil {
		return fail(err)
	}
	if err = s.analyzeMVT(ctx, r, v, log, text, loaded, loadError, mvtAPKFiles(captured)); err != nil {
		return fail(err)
	}
	if extendedReplay {
		err = s.analyzePreservedNative(ctx, r, v, log, text, captured, apkRequested)
	} else {
		err = s.analyzeNative(ctx, r, v, log, artifacts)
	}
	if err != nil {
		return fail(err)
	}
	for _, id := range []string{"androidqf", "firmware", "baseband", "ios-backup"} {
		r.Checks = append(r.Checks, model.Check{ID: id, Status: "NOT_AVAILABLE", Reason: "Not integrated into this offline workflow", Tool: id})
	}
	if err = ctx.Err(); err != nil {
		return fail(err)
	}
	if err = finalizeOffline(ctx, v, r, log, logPath); err != nil {
		return fail(err)
	}
	return r, path, nil
}

// resolveDestination resolves existing ancestors without creating or changing source directories.
func resolveDestination(path string) (string, error) {
	if path == "" {
		return "", errors.New("explicit derivative storage roots required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	parent := abs
	for {
		resolved, e := filepath.EvalSymlinks(parent)
		if e == nil {
			suffix, e := filepath.Rel(parent, abs)
			if e != nil {
				return "", e
			}
			return filepath.Join(resolved, suffix), nil
		}
		if !os.IsNotExist(e) {
			return "", e
		}
		next := filepath.Dir(parent)
		if next == parent {
			return "", e
		}
		parent = next
	}
}
