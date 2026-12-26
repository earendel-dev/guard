// guard provides a headless development interface to the same protected Core.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/earendel-dev/guard/core/appupdate"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/host"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/investigation"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/updates"
	"github.com/earendel-dev/guard/core/vault"
	"github.com/earendel-dev/guard/core/workspace"
)

// main keeps credentials and executable configuration outside source control.
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

// run exposes only fixed workflows; no raw shell or ADB passthrough exists.
func run() error {
	command := flag.String("command", "host", "init-workspace, host, devices, acquire, retry-clamav, continue-native, collect-androidqf-metadata, collect-androidqf-properties, reanalyze, import-androidqf, import-ios-backup, import-ios-decrypted-backup, import-ios-filesystem, import-samsung-backup, import-bugreport, import-intrusion-logs, analyze-disk-image, compare-apk-versions, preserve-backup, preserve-interrupted-case, restore-backup, verify, export, recover, recover-pending-case, recover-signed-case, save-case-copy, verify-case-copy, inspect-pending-audit, engine, protected-readiness, refresh-adb, refresh-mobile-hashes, refresh-clamav, refresh-clamav-engine, refresh-mvt, refresh-yara, refresh-yara-x, refresh-yara-rules, install-yara-rules, refresh-apk-signature-runtime, refresh-active-ioc, refresh-ioc-worker, install-update, update-status, rotate-update-key, stage-application-update, application-update-status, select-application-update, launch-selected-application")
	workspaceRoot := flag.String("workspace", "", "private storage-only development workspace; default is the owner configuration directory")
	configPath := flag.String("config", "", "operator-owned JSON configuration")
	serial := flag.String("serial", "", "explicit device identifier")
	apks := flag.Bool("consent-apks", false, "also authorize bounded acquisition of available package APK bytes and host-side DEX derivation; requires extended consent")
	progress := flag.Bool("progress", false, "emit phase and file counters to standard error during acquisition and file retries")
	longClamAV := flag.Bool("long-clamav", false, "allow longer ClamAV checks for acquisition and offline analysis")
	extended := flag.Bool("consent-extended", false, "also authorize collection of available settings, processes and recent logs for expanded MVT/IOC analysis")
	consent := flag.Bool("consent-readonly", false, "acknowledge ADB read access and collection of available device metadata")
	analysisConsent := flag.Bool("consent-analysis", false, "confirm original device owner's authorization to analyze saved forensic data")
	plaintextConsent := flag.Bool("consent-plaintext-export", false, "authorize local plaintext recovery of the preserved original")
	encryptedRecoveryConsent := flag.Bool("consent-encrypted-recovery", false, "authorize a new encrypted case from an interrupted case")
	highRisk := flag.Bool("high-risk", false, "include critical human safety advisory")
	casePath := flag.String("case", "", "case directory")
	output := flag.String("output", "", "new export archive path")
	keyPath := flag.String("key", "", "owner-held case key file; never sent to external services")
	comparisonPath := flag.String("compare-case", "", "second saved case directory for APK comparison")
	comparisonKey := flag.String("compare-key", "", "owner-held key file for the second saved case")
	caseDestination := flag.String("case-destination", "", "existing destination directory for a new encrypted case copy")
	keyDestination := flag.String("key-destination", "", "separate existing directory for a new owner-key copy, or the saved key directory when verifying")
	keyBackupConsent := flag.Bool("consent-key-backup", false, "explicitly authorize a separate local backup of the owner key")
	engineConfig := flag.String("engine-config", "", "verified offline engine JSON configuration")
	inputPath := flag.String("input", "", "host-side evidence copy for a reviewed offline engine")
	backupKind := flag.String("backup-kind", "OPAQUE_BACKUP", "preservation label: ANDROID_BACKUP, IOS_BACKUP, IOS_BACKUP_FOLDER, IOS_SYSDIAGNOSE, DISK_IMAGE or OPAQUE_BACKUP")
	updateRoot := flag.String("update-root", "", "owner-private update storage or reviewed ADB staging directory")
	installedSequence := flag.Uint64("installed-sequence", 0, "trusted sequence of the application already installed")
	applicationSequence := flag.Uint64("application-sequence", 0, "staged sequence explicitly reviewed for the next launch")
	applicationDigest := flag.String("application-manifest-sha256", "", "staged manifest digest explicitly reviewed for the next launch")
	component := flag.String("component", "", "explicit enrolled update component identifier")
	metadataPath := flag.String("metadata", "", "publisher-signed JSON metadata")
	signaturePath := flag.String("signature", "", "base64 Ed25519 metadata signature")
	trustKeyPath := flag.String("trust-key", "", "independently verified base64 Ed25519 public key; never auto-enrolled")
	newKeyFingerprint := flag.String("new-key-fingerprint", "", "explicitly reviewed SHA-256 fingerprint for a dual-signed key rotation")
	flag.Parse()
	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	printJSON := func(value any) error {
		data, e := json.MarshalIndent(value, "", "  ")
		if e == nil {
			fmt.Println(string(data))
		}
		return e
	}
	switch *command {
	case "compare-apk-versions":
		result, err := investigation.CompareAPKVersions(ctx, *casePath, *keyPath, *comparisonPath, *comparisonKey, *analysisConsent)
		if err != nil {
			return err
		}
		return printJSON(result)
	case "save-case-copy", "verify-case-copy":
		var receipt vault.CaseCopyReceipt
		var err error
		if *command == "save-case-copy" {
			receipt, err = vault.SaveCaseCopy(ctx, *casePath, *keyPath, *caseDestination, *keyDestination, *keyBackupConsent)
		} else {
			receipt, err = vault.VerifyCaseCopy(ctx, *casePath, *keyDestination)
		}
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "init-workspace":
		root := *workspaceRoot
		if root == "" {
			var err error
			root, err = workspace.DefaultRoot()
			if err != nil {
				return err
			}
		}
		path, _, err := workspace.Init(root)
		if err != nil {
			return err
		}
		// One path only, for the fixed local launcher; no credentials or evidence.
		fmt.Println(path)
		return nil
	case "restore-backup":
		receipt, err := vault.RestoreBackup(ctx, *casePath, *keyPath, *output, *plaintextConsent)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "inspect-pending-audit":
		inspection, err := vault.InspectPendingAudit(*casePath, *keyPath)
		if err != nil {
			return err
		}
		return printJSON(inspection)
	case "recover-pending-case":
		receipt, err := vault.RecoverPending(ctx, *casePath, *keyPath, *output, *plaintextConsent)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "recover-signed-case":
		receipt, err := vault.RecoverSignedArchive(ctx, *casePath, *keyPath, *output)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "stage-application-update", "application-update-status", "select-application-update", "launch-selected-application":
		public, err := appupdate.ReadPublisherKey(*trustKeyPath)
		if err != nil {
			return err
		}
		var receipt appupdate.Receipt
		switch *command {
		case "stage-application-update":
			receipt, err = appupdate.Stage(ctx, *updateRoot, *inputPath, public, *installedSequence)
		case "application-update-status":
			receipt, err = appupdate.Status(ctx, *updateRoot, public, *installedSequence)
		case "select-application-update":
			receipt, err = appupdate.Select(ctx, *updateRoot, public, *installedSequence, *applicationSequence, *applicationDigest)
		case "launch-selected-application":
			return appupdate.Launch(ctx, *updateRoot, public)
		}
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "install-update", "update-status", "rotate-update-key":
		if *updateRoot == "" {
			return fmt.Errorf("explicit private update root required")
		}
		publicBytes, e := integrity.ReadFileBounded(*trustKeyPath, 4096)
		if e != nil {
			return e
		}
		public, e := base64.StdEncoding.DecodeString(strings.TrimSpace(string(publicBytes)))
		if e != nil {
			return e
		}
		store, e := updates.OpenStore(ctx, *updateRoot, map[string]ed25519.PublicKey{*component: public})
		if e != nil {
			return e
		}
		if *command == "rotate-update-key" {
			raw, e := integrity.ReadFileBounded(*inputPath, 16<<10)
			if e != nil {
				return e
			}
			rotation, e := updates.ParseRotation(raw)
			if e != nil {
				return e
			}
			if e = store.RotateKey(ctx, *component, rotation, *newKeyFingerprint, time.Now().UTC()); e != nil {
				return e
			}
			key, proof, e := store.SigningIdentity(ctx, *component)
			if e != nil {
				return e
			}
			return printJSON(map[string]any{"component": *component, "status": "KEY_ROTATED", "generation": len(proof), "current_key_fingerprint": updates.KeyFingerprint(key), "executed": false})
		}
		var active updates.Activation
		if *command == "install-update" {
			metadata, e := integrity.ReadFileBounded(*metadataPath, 64<<10)
			if e != nil {
				return e
			}
			payload, e := integrity.ReadFileBounded(*inputPath, 32<<20)
			if e != nil {
				return e
			}
			encoded, e := integrity.ReadFileBounded(*signaturePath, 4096)
			if e != nil {
				return e
			}
			signature, e := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
			if e != nil {
				return e
			}
			active, e = store.Install(ctx, *component, metadata, payload, signature, time.Now().UTC())
			if e != nil {
				return e
			}
		} else {
			active, _, e = store.Current(ctx, *component, time.Now().UTC())
			if e != nil {
				return e
			}
		}
		var metadata updates.Metadata
		if e = json.Unmarshal(active.Metadata, &metadata); e != nil {
			return e
		}
		return printJSON(map[string]any{"component": metadata.Component, "sequence": metadata.Sequence, "sha256": metadata.SHA256, "expires": metadata.Expires, "license": metadata.License, "status": "VERIFIED_DATA_ONLY", "executed": false})
	case "engine":
		data, e := os.ReadFile(*engineConfig)
		if e != nil {
			return e
		}
		var config engines.Config
		if e = json.Unmarshal(data, &config); e != nil {
			return e
		}
		result := engines.Run(ctx, config, *inputPath, *output)
		if e = printJSON(result); e != nil {
			return e
		}
		if result.Status == "FAILED" || result.Status == "BLOCKED" {
			return fmt.Errorf("offline engine did not complete")
		}
		return nil
	case "recover":
		return vault.Recover(*casePath, *keyPath, *output)
	case "host":
		return printJSON(host.Assess(ctx))
	case "verify":
		m, e := vault.Verify(*casePath)
		if e != nil {
			return e
		}
		return printJSON(m)
	case "export":
		return vault.Export(*casePath, *output)
	}
	if *configPath == "" {
		return fmt.Errorf("operator configuration required")
	}
	data, e := os.ReadFile(*configPath)
	if e != nil {
		return e
	}
	var c investigation.Config
	if e = json.Unmarshal(data, &c); e != nil {
		return e
	}
	c.ConfigPath = *configPath
	c.ConfigSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
	service := investigation.New(c)
	if err := service.SetLongClamAV(*longClamAV); err != nil {
		return err
	}
	// Direct imports and reanalysis do not enter Service.offlineSession.
	if *longClamAV && (strings.HasPrefix(*command, "import-") || *command == "reanalyze" || *command == "analyze-disk-image") {
		ctx = process.WithLongClamAV(ctx)
	}
	switch *command {
	case "protected-readiness":
		snapshot, err := service.ProtectedReadiness(ctx)
		if err != nil {
			return err
		}
		return printJSON(snapshot)
	case "refresh-active-ioc":
		receipt, err := service.RefreshActiveIOC(ctx)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "refresh-ioc-worker":
		receipt, err := investigation.RefreshIOCWorker(ctx, c)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "refresh-adb":
		receipt, err := investigation.RefreshWindowsADB(ctx, c, *inputPath, *updateRoot)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "refresh-mobile-hashes":
		receipt, err := investigation.RefreshMobileHashes(ctx, c)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "refresh-clamav":
		receipt, err := investigation.RefreshClamAV(ctx, c)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "refresh-mvt":
		receipt, err := investigation.RefreshMVT(ctx, c, *inputPath)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "refresh-clamav-engine":
		receipt, err := investigation.RefreshClamAVEngine(ctx, c, *inputPath)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "refresh-yara":
		receipt, err := investigation.RefreshYara(ctx, c, *inputPath)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "refresh-yara-x":
		receipt, err := investigation.RefreshYaraX(ctx, c, *inputPath)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "refresh-yara-rules", "install-yara-rules":
		var receipt investigation.YaraRulesRefreshResult
		var err error
		if *command == "refresh-yara-rules" {
			receipt, err = investigation.RefreshYaraRules(ctx, c)
		} else {
			receipt, err = investigation.InstallYaraRules(ctx, c, *metadataPath, *inputPath, *signaturePath)
		}
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "refresh-apk-signature-runtime":
		receipt, err := investigation.RefreshAPKSignatureRuntime(ctx, c, *inputPath)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "preserve-interrupted-case":
		r, path, err := investigation.PreserveInterruptedCase(ctx, c, *casePath, *keyPath, *encryptedRecoveryConsent)
		if err != nil {
			return fmt.Errorf("interrupted case recovery incomplete: %w", err)
		}
		return printJSON(map[string]any{"case_path": path, "report": r})
	case "analyze-disk-image":
		r, path, err := investigation.AnalyzeDiskImage(ctx, c, *inputPath, *analysisConsent)
		if err != nil {
			return fmt.Errorf("disk image analysis incomplete; retained case %q: %w", path, err)
		}
		return printJSON(map[string]any{"case_path": path, "report": r})
	case "preserve-backup":
		r, path, err := investigation.PreserveBackup(ctx, c, *inputPath, *backupKind, *analysisConsent)
		if err != nil {
			return fmt.Errorf("backup preservation incomplete; retained case %q: %w", path, err)
		}
		return printJSON(map[string]any{"case_path": path, "report": r})
	case "devices":
		devices, e := service.Devices(ctx)
		if e != nil {
			return e
		}
		return printJSON(devices)
	case "import-androidqf", "import-ios-backup", "import-ios-decrypted-backup", "import-ios-filesystem", "import-bugreport", "import-intrusion-logs", "import-samsung-backup":
		run := investigation.ImportAndroidQF
		if *command == "import-ios-backup" {
			run = investigation.ImportIOSBackup
		} else if *command == "import-ios-decrypted-backup" {
			run = investigation.ImportIOSDecryptedBackup
		} else if *command == "import-ios-filesystem" {
			run = investigation.ImportIOSFilesystem
		} else if *command == "import-samsung-backup" {
			run = investigation.ImportSamsungBackup
		} else if *command == "import-bugreport" {
			run = investigation.ImportBugreport
		} else if *command == "import-intrusion-logs" {
			run = investigation.ImportIntrusionLogs
		}
		r, path, err := run(ctx, c, *inputPath, *analysisConsent)
		if err != nil {
			return fmt.Errorf("saved-data import failed; preserved case directory %q: %w", path, err)
		}
		return printJSON(map[string]any{"case_path": path, "report": r})
	case "retry-clamav", "continue-native":
		if !*analysisConsent {
			return fmt.Errorf("saved analysis consent required")
		}
		if *progress {
			watch, stop := context.WithCancel(ctx)
			defer stop()
			go reportAcquisitionProgress(watch, service)
		}
		path, err := service.ContinueNative(ctx, *casePath, *keyPath, *comparisonPath, *comparisonKey, *command == "retry-clamav")
		if err != nil {
			return fmt.Errorf("file continuation failed: %w", err)
		}
		return printJSON(map[string]any{"case_path": path, "report": service.State()["report"], "nothing_pending": path == ""})
	case "reanalyze":
		r, path, err := investigation.Reanalyze(ctx, c, *casePath, *keyPath)
		if err != nil {
			return fmt.Errorf("offline reanalysis failed; preserved derivative directory %q: %w", path, err)
		}
		return printJSON(map[string]any{"case_path": path, "report": r})
	case "collect-androidqf-properties", "collect-androidqf-metadata":
		collect := service.CollectAndroidQFMetadata
		if *command == "collect-androidqf-properties" {
			collect = service.CollectAndroidQFProperties
		}
		path, err := collect(ctx, *serial, *consent)
		if err != nil {
			return fmt.Errorf("AndroidQF metadata collection failed: %w", err)
		}
		return printJSON(map[string]any{"case_path": path, "report": service.State()["report"]})
	case "acquire":
		if *progress {
			watch, stop := context.WithCancel(ctx)
			defer stop()
			go reportAcquisitionProgress(watch, service)
		}
		var r *model.Report
		var e error
		if *apks {
			if !*extended {
				return fmt.Errorf("APK collection requires -consent-extended")
			}
			r, e = service.RunDeep(ctx, *serial, *consent, true, true, *highRisk)
		} else if *extended {
			r, e = service.RunExtended(ctx, *serial, *consent, true, *highRisk)
		} else {
			r, e = service.Run(ctx, *serial, *consent, *highRisk)
		}
		if e != nil {
			return e
		}
		return printJSON(r)
	default:
		return fmt.Errorf("unknown command")
	}
}

// Only the fixed phase and numeric counters go to stderr. Never serialize
// the full service state, which may contain evidence and local paths.
func reportAcquisitionProgress(ctx context.Context, service *investigation.Service) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			state := service.State()
			if state["running"] != true {
				continue
			}
			out := map[string]any{}
			for _, name := range []string{"progress", "apk_package_number", "apk_package_total", "native_file_completed", "native_file_total", "native_outcomes", "native_active", "native_available_mib"} {
				if value, ok := state[name]; ok {
					out[name] = value
				}
			}
			if err := json.NewEncoder(os.Stderr).Encode(out); err != nil {
				return
			}
		}
	}
}
