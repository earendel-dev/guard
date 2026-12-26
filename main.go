//go:build desktop

// guard desktop binds only safe investigation workflows to the webview.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/intelligence"
	"github.com/earendel-dev/guard/core/investigation"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

//go:embed all:ui/dist
var assets embed.FS

// Desktop exposes no shell, arbitrary file reader or destructive device operation.
type Desktop struct {
	ctx                context.Context
	service            *investigation.Service
	configurationError string
	startupComplete    atomic.Bool
	phoneCheckActive   atomic.Bool
}

func (d *Desktop) closeWouldInterrupt() bool {
	return d.phoneCheckActive.Load() || d.startupComplete.Load() && d.service != nil && d.service.Busy()
}

func (d *Desktop) beforeClose(ctx context.Context) bool {
	if !d.closeWouldInterrupt() {
		return false
	}
	runtime.EventsEmit(ctx, "close-blocked")
	return true
}

// startup reads operator configuration from a path selected outside the UI.
func (d *Desktop) startup(ctx context.Context) {
	defer d.startupComplete.Store(true)
	d.ctx = ctx
	executable, e := os.Executable()
	if e != nil {
		d.configurationError = "Operator configuration missing. See docs/DEVELOPMENT.md."
		return
	}
	path, e := configuration.OperatorPath(filepath.Dir(executable))
	if e != nil {
		d.configurationError = e.Error()
		return
	}
	data, e := os.ReadFile(path)
	if e != nil {
		d.configurationError = "Operator configuration cannot be read. See docs/DEVELOPMENT.md."
		return
	}
	var config investigation.Config
	if e = json.Unmarshal(data, &config); e != nil {
		d.configurationError = "Invalid operator configuration"
		return
	}
	config.ConfigPath = path
	config.ConfigSHA256, _ = broker.Digest(path)
	d.service = investigation.New(config)
}

// Status reports readiness, progress and the current case without private keys.
func (d *Desktop) Status(knownCaseID string) map[string]any {
	var state map[string]any
	if d.service == nil {
		state = map[string]any{"running": false, "progress": "CONFIGURATION_REQUIRED", "error": d.configurationError}
	} else {
		state = d.service.StateSince(knownCaseID)
	}
	// This is a launcher disclosure, not host or storage attestation.
	state["volatile_session"] = os.Getenv("GUARD_VOLATILE_SESSION") == "1" || os.Getenv("PRESSGUARD_VOLATILE_SESSION") == "1"
	return state
}

// Devices enumerates only through the policy-owned broker.
func (d *Desktop) Devices() ([]broker.Device, error) {
	if d.service == nil {
		return nil, fmt.Errorf("operator configuration required")
	}
	return d.service.Devices(d.ctx)
}

// Host collects read-only observations without changing host settings.
func (d *Desktop) Host() (map[string]any, error) {
	if d.service == nil {
		return nil, fmt.Errorf("operator configuration required")
	}
	return d.service.AssessHost(d.ctx)
}

// Readiness accepts no paths/commands from the webview and starts no engines.
func (d *Desktop) Readiness() (investigation.ReadinessSnapshot, error) {
	if d.service == nil {
		return investigation.ReadinessSnapshot{}, fmt.Errorf("operator configuration required")
	}
	return d.service.Readiness(d.ctx)
}

// Start schedules an explicitly consented session without blocking the webview.
func (d *Desktop) Start(serial string, consent, highRisk bool) error {
	return d.start(serial, consent, false, false, highRisk)
}

func (d *Desktop) StartExtended(serial string, consent, extendedConsent, highRisk bool) error {
	if !extendedConsent {
		return fmt.Errorf("extended acquisition consent required")
	}
	return d.start(serial, consent, true, false, highRisk)
}

func (d *Desktop) StartDeep(serial string, consent, extendedConsent, apkConsent, highRisk bool) error {
	if !extendedConsent || !apkConsent {
		return fmt.Errorf("extended and APK consent required")
	}
	return d.start(serial, consent, true, true, highRisk)
}

func (d *Desktop) start(serial string, consent, extended, apks, highRisk bool) error {
	if d.service == nil {
		return fmt.Errorf("operator configuration required")
	}
	if !consent {
		return fmt.Errorf("read-only consent required")
	}
	if d.service.Busy() || !d.phoneCheckActive.CompareAndSwap(false, true) {
		return fmt.Errorf("session already running")
	}
	go func() {
		defer d.phoneCheckActive.Store(false)
		run := d.service.Run
		if extended {
			run = func(ctx context.Context, serial string, consent, highRisk bool) (*model.Report, error) {
				return d.service.RunExtended(ctx, serial, consent, true, highRisk)
			}
		}
		if apks {
			run = func(ctx context.Context, serial string, consent, highRisk bool) (*model.Report, error) {
				return d.service.RunDeep(ctx, serial, consent, true, true, highRisk)
			}
		}
		_, e := run(d.ctx, serial, consent, highRisk)
		if e != nil {
			runtime.EventsEmit(d.ctx, "investigation-error", e.Error())
		}
		runtime.EventsEmit(d.ctx, "investigation-finished")
	}()
	return nil
}

// SetLongClamAV only changes the time allowance for subsequent checks.
func (d *Desktop) SetLongClamAV(enabled bool) error {
	if d.service == nil || d.phoneCheckActive.Load() {
		return fmt.Errorf("ClamAV timing unavailable")
	}
	return d.service.SetLongClamAV(enabled)
}

// Cancel requests safe cancellation while retaining acquired artifacts.
func (d *Desktop) Cancel() {
	if d.service != nil {
		d.service.Cancel()
	}
}

// ReplayCase obtains paths exclusively from native owner dialogs, never webview-supplied paths.
func (d *Desktop) ReplayCase(language string) (string, error) {
	source, key, err := d.pickAnalysisCase(language, "selectCase")
	if err != nil || source == "" {
		return "", err
	}
	return d.service.ReplayCase(d.ctx, source, key)
}

// ExtendedClamAV accepts only the displayed case identity, scope and consent.
func (d *Desktop) ExtendedClamAV(language, caseID, mode string, consent bool) (string, error) {
	if d.service == nil || !consent {
		return "", fmt.Errorf("extended analysis requires consent")
	}
	var original, key string
	if mode == "SUPPLEMENT" {
		var err error
		original, key, err = d.pickAnalysisCase(language, "selectCase")
		if err != nil || original == "" {
			return "", err
		}
	}
	path, err := d.service.ExtendedClamAV(d.ctx, caseID, mode, original, key)
	if err != nil {
		return "", err
	}
	if path == "" {
		return "NOTHING_PENDING", nil
	}
	return "SAVED", nil
}

// ContinueNative accepts mode flags only. Both case/key pairs come from native dialogs.
func (d *Desktop) ContinueNative(language string, clamOnly, previous bool) (string, error) {
	source, key, err := d.pickAnalysisCase(language, "selectCase")
	if err != nil || source == "" {
		return "", err
	}
	var prior, priorKey string
	if previous {
		prior, priorKey, err = d.pickAnalysisCase(language, "selectSupplement")
		if err != nil || prior == "" {
			return "", err
		}
	}
	path, err := d.service.ContinueNative(d.ctx, source, key, prior, priorKey, clamOnly)
	if err == nil && path == "" {
		return "NOTHING_PENDING", nil
	}
	return path, err
}

func (d *Desktop) pickAnalysisCase(language, title string) (string, string, error) {
	if d.service == nil {
		return "", "", fmt.Errorf("operator configuration required")
	}
	if d.service.State()["running"] == true {
		return "", "", fmt.Errorf("session already running")
	}
	source, err := runtime.OpenDirectoryDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, title)})
	if err != nil || source == "" {
		return "", "", err
	}
	key, err := runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "selectKey"), Filters: []runtime.FileFilter{{DisplayName: dialogText(language, "ownerKey"), Pattern: "*.key"}}})
	if err != nil || key == "" {
		return "", "", err
	}
	return source, key, nil
}

// CollectAndroidQFProperties starts the consented AndroidQF property read.
func (d *Desktop) CollectAndroidQFProperties(serial string, consent bool) (string, error) {
	if d.service == nil {
		return "", fmt.Errorf("operator configuration required")
	}
	return d.service.CollectAndroidQFProperties(d.ctx, serial, consent)
}

// CollectAndroidQFMetadata runs the reviewed direct AndroidQF metadata profile.
func (d *Desktop) CollectAndroidQFMetadata(serial string, consent bool) (string, error) {
	if d.service == nil {
		return "", fmt.Errorf("operator configuration required")
	}
	return d.service.CollectAndroidQFMetadata(d.ctx, serial, consent)
}

// ImportAndroidQF accepts only native owner-selected input and explicit analysis authorization.
func (d *Desktop) ImportAndroidQF(language string, consent bool, archive bool) (string, error) {
	if d.service == nil {
		return "", fmt.Errorf("operator configuration required")
	}
	if !consent {
		return "", fmt.Errorf("saved-data analysis authorization required")
	}
	if d.service.State()["running"] == true {
		return "", fmt.Errorf("session already running")
	}
	var directory string
	var err error
	if archive {
		directory, err = runtime.OpenFileDialog(d.ctx, importArchiveDialog(language, "selectAndroidQFArchive", "androidQFArchiveFilter"))
	} else {
		directory, err = runtime.OpenDirectoryDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "selectAndroidQF")})
	}
	if err != nil || directory == "" {
		return "", err
	}
	return d.service.ImportAndroidQF(d.ctx, directory, consent)
}

// ImportBugreport selects only a saved archive after explicit owner authorization.
func (d *Desktop) ImportBugreport(language string, consent bool) (string, error) {
	if d.service == nil || !consent {
		return "", fmt.Errorf("operator configuration and saved-bugreport owner authorization required")
	}
	if d.service.State()["running"] == true {
		return "", fmt.Errorf("session already running")
	}
	source, err := runtime.OpenFileDialog(d.ctx, importArchiveDialog(language, "importBugreport", "androidBugreportArchiveFilter"))
	if err != nil || source == "" {
		return "", err
	}
	return d.service.ImportBugreport(d.ctx, source, consent)
}

// ImportIntrusionLogs selects saved data through native dialogs only.
func (d *Desktop) ImportIntrusionLogs(language string, consent bool, archive bool) (string, error) {
	if d.service == nil || !consent {
		return "", fmt.Errorf("operator configuration and saved-data owner authorization required")
	}
	if d.service.State()["running"] == true {
		return "", fmt.Errorf("session already running")
	}
	var source string
	var err error
	if archive {
		source, err = runtime.OpenFileDialog(d.ctx, importArchiveDialog(language, "importIntrusionLogs", "androidIntrusionArchiveFilter"))
	} else {
		source, err = runtime.OpenDirectoryDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "importIntrusionLogs")})
	}
	if err != nil || source == "" {
		return "", err
	}
	return d.service.ImportIntrusionLogs(d.ctx, source, consent)
}

// ImportIOSBackup accepts only native owner-selected saved evidence.
func (d *Desktop) ImportIOSBackup(language string, consent bool, archive bool) (string, error) {
	return d.importIOSSource(language, consent, archive, "backup", nil)
}

func (d *Desktop) ImportIOSBackupWithPassword(language string, consent, archive bool, password string) (string, error) {
	secret := []byte(password)
	defer clear(secret)
	if len(secret) == 0 || len(secret) > 1024 {
		return "", fmt.Errorf("an iOS backup password of at most 1024 bytes is required")
	}
	return d.importIOSSource(language, consent, archive, "backup", secret)
}

// ImportIOSDecryptedBackup accepts a native owner-selected MVT copy with its receipt.
func (d *Desktop) ImportIOSDecryptedBackup(language string, consent, archive bool) (string, error) {
	return d.importIOSSource(language, consent, archive, "decrypted-backup", nil)
}

func (d *Desktop) ImportIOSFilesystem(language string, consent, archive bool) (string, error) {
	return d.importIOSSource(language, consent, archive, "filesystem", nil)
}

func (d *Desktop) importIOSSource(language string, consent, archive bool, kind string, password []byte) (string, error) {
	if d.service == nil || !consent {
		return "", fmt.Errorf("operator configuration and saved-data owner authorization required")
	}
	if d.service.State()["running"] == true {
		return "", fmt.Errorf("session already running")
	}
	var source string
	var err error
	folderTitle, archiveTitle := "selectIOSBackup", "selectIOSArchive"
	if kind == "filesystem" {
		folderTitle, archiveTitle = "iosFilesystemFolder", "iosFilesystemZIP"
	}
	if archive {
		source, err = runtime.OpenFileDialog(d.ctx, importArchiveDialog(language, archiveTitle, "iosBackupArchiveFilter"))
	} else {
		source, err = runtime.OpenDirectoryDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, folderTitle)})
	}
	if err != nil || source == "" {
		return "", err
	}
	switch kind {
	case "filesystem":
		return d.service.ImportIOSFilesystem(d.ctx, source, consent)
	case "decrypted-backup":
		return d.service.ImportIOSDecryptedBackup(d.ctx, source, consent)
	default:
		if len(password) > 0 {
			return d.service.ImportIOSBackupWithPassword(d.ctx, source, consent, password)
		}
		return d.service.ImportIOSBackup(d.ctx, source, consent)
	}
}

// OpenSavedCase opens a case and its separately held key selected by the owner.
func (d *Desktop) OpenSavedCase(language string) (string, error) {
	if d.service == nil {
		return "", fmt.Errorf("operator configuration required")
	}
	if d.service.State()["running"] == true {
		return "", fmt.Errorf("another operation is active")
	}
	root, err := runtime.OpenDirectoryDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "selectCase")})
	if err != nil || root == "" {
		return "", err
	}
	key, err := runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "selectKey"), Filters: []runtime.FileFilter{{DisplayName: dialogText(language, "ownerKey"), Pattern: "*.key"}}})
	if err != nil || key == "" {
		return "", err
	}
	return d.service.OpenSavedCase(d.ctx, root, key)
}

// IntrusionTimeline displays verified data from the already selected case.
func (d *Desktop) IntrusionTimeline(caseID string) (*investigation.IntrusionTimelineView, error) {
	if d.service == nil {
		return nil, fmt.Errorf("operator configuration required")
	}
	return d.service.IntrusionTimeline(d.ctx, caseID)
}

// IOSSafariTimeline opens the verified Safari timeline of the selected case.
func (d *Desktop) IOSSafariTimeline(caseID string) (*investigation.IOSSafariTimelineView, error) {
	if d.service == nil {
		return nil, fmt.Errorf("operator configuration required")
	}
	return d.service.IOSSafariTimeline(d.ctx, caseID)
}

// IOSCrashContext opens verified crash context for the selected saved case.
func (d *Desktop) IOSCrashContext(caseID string) (*investigation.IOSCrashContextView, error) {
	if d.service == nil {
		return nil, fmt.Errorf("operator configuration required")
	}
	return d.service.IOSCrashContext(d.ctx, caseID)
}

func (d *Desktop) APKPackageCoverage(caseID string) (*investigation.APKPackageCoverageView, error) {
	if d.service == nil {
		return nil, fmt.Errorf("operator configuration required")
	}
	return d.service.APKPackageCoverage(d.ctx, caseID)
}

func (d *Desktop) ScannerFiles(caseID, checkID, artifact string) (*investigation.ScannerFilesView, error) {
	if d.service == nil {
		return nil, fmt.Errorf("operator configuration required")
	}
	return d.service.ScannerFiles(d.ctx, caseID, checkID, artifact)
}

// CompareAPKVersions opens two explicitly ordered cases with native pickers.
func (d *Desktop) CompareAPKVersions(language string, consent bool) (*investigation.APKVersionComparison, error) {
	if d.service == nil || !consent {
		return nil, fmt.Errorf("operator configuration and authorization for both cases required")
	}
	if d.service.State()["running"] == true {
		return nil, fmt.Errorf("another operation is active")
	}
	pick := func(caseLabel, keyLabel string) (root, key string, err error) {
		root, err = runtime.OpenDirectoryDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, caseLabel)})
		if err != nil || root == "" {
			return root, "", err
		}
		key, err = runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{
			Title: dialogText(language, keyLabel), Filters: []runtime.FileFilter{{DisplayName: dialogText(language, "ownerKey"), Pattern: "*.key"}},
		})
		return root, key, err
	}
	baseline, baselineKey, err := pick("apkCompareSelectBaseline", "apkCompareSelectBaselineKey")
	if err != nil || baselineKey == "" {
		return nil, err
	}
	comparison, comparisonKey, err := pick("apkCompareSelectComparison", "apkCompareSelectComparisonKey")
	if err != nil || comparisonKey == "" {
		return nil, err
	}
	result, err := d.service.CompareAPKVersions(d.ctx, baseline, baselineKey, comparison, comparisonKey, consent)
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (d *Desktop) RecoverCase(language string, consent bool) (string, error) {
	return d.recoverSelected(language, consent, false)
}

func (d *Desktop) RestoreBackup(language string, consent bool) (string, error) {
	return d.recoverSelected(language, consent, true)
}

type PendingRecoveryResult struct {
	Path      string `json:"path"`
	Recovered int    `json:"recovered"`
	Skipped   int    `json:"skipped"`
}

func (d *Desktop) RecoverPendingCase(language string, consent bool) (PendingRecoveryResult, error) {
	source, key, destination, err := d.selectRecoveryPaths(language, "selectPendingCase", "guard-interrupted", consent)
	if err != nil || destination == "" {
		return PendingRecoveryResult{}, err
	}
	receipt, err := d.service.RecoverPendingCase(d.ctx, source, key, destination, consent)
	if err != nil {
		return PendingRecoveryResult{}, fmt.Errorf("recovery incomplete; inspect private destination %q: %w", destination, err)
	}
	return PendingRecoveryResult{
		Path: destination, Recovered: len(receipt.Recovered),
		Skipped: len(receipt.Unreadable) + receipt.IgnoredEntries,
	}, nil
}

func (d *Desktop) PreserveInterruptedCase(language string, consent bool) (string, error) {
	if d.service == nil || !consent {
		return "", fmt.Errorf("operator configuration and encrypted recovery consent required")
	}
	if d.service.State()["running"] == true {
		return "", fmt.Errorf("another operation is active")
	}
	source, err := runtime.OpenDirectoryDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "selectPendingCase")})
	if err != nil || source == "" {
		return "", err
	}
	key, err := runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "selectKey"), Filters: []runtime.FileFilter{{DisplayName: dialogText(language, "ownerKey"), Pattern: "*.key"}}})
	if err != nil || key == "" {
		return "", err
	}
	return d.service.PreserveInterruptedCase(d.ctx, source, key, consent)
}

func (d *Desktop) recoverSelected(language string, consent, backup bool) (string, error) {
	source, key, destination, err := d.selectRecoveryPaths(language, "selectCase", "guard-recovered", consent)
	if err != nil || destination == "" {
		return "", err
	}
	if backup {
		_, err = d.service.RestoreBackup(d.ctx, source, key, destination, consent)
	} else {
		_, err = d.service.RecoverCase(d.ctx, source, key, destination, consent)
	}
	if err != nil {
		return "", fmt.Errorf("recovery incomplete; inspect private destination %q: %w", destination, err)
	}
	return destination, nil
}

func (d *Desktop) selectRecoveryPaths(language, sourceTitle, prefix string, consent bool) (string, string, string, error) {
	if d.service == nil || !consent {
		return "", "", "", fmt.Errorf("operator configuration and specific plaintext consent required")
	}
	if d.service.State()["running"] == true {
		return "", "", "", fmt.Errorf("another operation is active")
	}
	source, err := runtime.OpenDirectoryDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, sourceTitle)})
	if err != nil || source == "" {
		return "", "", "", err
	}
	key, err := runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "selectKey"), Filters: []runtime.FileFilter{{DisplayName: dialogText(language, "ownerKey"), Pattern: "*.key"}}})
	if err != nil || key == "" {
		return "", "", "", err
	}
	parent, err := runtime.OpenDirectoryDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "recoveryDestination")})
	if err != nil || parent == "" {
		return "", "", "", err
	}
	destination := filepath.Join(parent, fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()))
	return source, key, destination, nil
}

func (d *Desktop) PreserveBackup(language, kind string, consent bool) (string, error) {
	if d.service == nil || !consent {
		return "", fmt.Errorf("operator configuration and saved-data owner authorization required")
	}
	if d.service.State()["running"] == true {
		return "", fmt.Errorf("another operation is active")
	}
	if !vault.SupportsBackupKind(kind) {
		return "", fmt.Errorf("unsupported backup kind")
	}
	var source string
	var err error
	if kind == vault.IOSBackupFolder {
		source, err = runtime.OpenDirectoryDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "selectIOSBackup")})
	} else if kind == vault.DiskImage {
		source, err = runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "diskImageSelect")})
	} else {
		source, err = runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "backupSelect")})
	}
	if err != nil || source == "" {
		return "", err
	}
	path, err := d.service.PreserveBackup(d.ctx, source, kind, consent)
	if err != nil {
		return "", fmt.Errorf("backup preservation incomplete; retained case %q: %w", path, err)
	}
	return path, nil
}

func (d *Desktop) AnalyzeDiskImage(language string, consent bool) (string, error) {
	if d.service == nil || !consent {
		return "", fmt.Errorf("operator configuration and saved-data owner authorization required")
	}
	if d.service.State()["running"] == true {
		return "", fmt.Errorf("another operation is active")
	}
	source, err := runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "analyzeDiskImage")})
	if err != nil || source == "" {
		return "", err
	}
	path, err := d.service.AnalyzeDiskImage(d.ctx, source, consent)
	if err != nil {
		return "", fmt.Errorf("disk image analysis incomplete; retained case %q: %w", path, err)
	}
	return path, nil
}

func (d *Desktop) Export(language string) (string, error) {
	if d.service == nil {
		return "", fmt.Errorf("operator configuration required")
	}
	return d.service.ExportCaseUsing(d.ctx, d.chooseCaseExport(language, "export", "guard-case.zip"))
}

func (d *Desktop) ExportAISummary(language, caseID string) (string, error) {
	if d.service == nil {
		return "", fmt.Errorf("operator configuration required")
	}
	return d.service.ExportAISummaryUsing(d.ctx, caseID, func() (string, error) {
		return runtime.SaveFileDialog(d.ctx, runtime.SaveDialogOptions{
			Title: dialogText(language, "aiSummaryExport"), DefaultFilename: "guard-analysis-summary.txt",
			Filters: []runtime.FileFilter{{DisplayName: "TXT", Pattern: "*.txt"}},
		})
	})
}

func (d *Desktop) OpenOfficialBackupGuide(platform string) error {
	switch platform {
	case "ios":
		runtime.BrowserOpenURL(d.ctx, "https://support.apple.com/en-us/108967")
	case "ios-linux":
		runtime.BrowserOpenURL(d.ctx, "https://docs.mvt.re/en/stable/ios/backup/pymobiledevice3/")
	case "ios-linux-upstream":
		runtime.BrowserOpenURL(d.ctx, "https://github.com/doronz88/pymobiledevice3/releases")
	case "ios-install":
		runtime.BrowserOpenURL(d.ctx, "https://apps.microsoft.com/detail/9np83lwlpz9k")
	case "samsung":
		runtime.BrowserOpenURL(d.ctx, "https://www.samsung.com/us/support/answer/ANS10002458/")
	case "samsung-official":
		runtime.BrowserOpenURL(d.ctx, "https://www.samsung.com/us/apps/smart-switch/")
	case "samsung-install":
		runtime.BrowserOpenURL(d.ctx, "https://apps.microsoft.com/detail/9nh4f7j77cpd")
	default:
		return fmt.Errorf("unsupported backup provider")
	}
	return nil
}

func (d *Desktop) ImportSamsungBackup(language string, consent bool) (string, error) {
	if d.service == nil || !consent {
		return "", fmt.Errorf("operator configuration and saved-data owner authorization required")
	}
	source, err := runtime.OpenDirectoryDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "backupSamsungImport")})
	if err != nil || source == "" {
		return "", err
	}
	return d.service.ImportSamsungBackup(d.ctx, source, consent)
}

func (d *Desktop) ImportSamsungZIP(language string, consent bool) (string, error) {
	if d.service == nil || !consent {
		return "", fmt.Errorf("operator configuration and saved-data owner authorization required")
	}
	source, err := runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{
		Title: dialogText(language, "importSamsungZIP"), Filters: []runtime.FileFilter{{DisplayName: "ZIP", Pattern: "*.zip"}},
	})
	if err != nil || source == "" {
		return "", err
	}
	return d.service.ImportSamsungBackup(d.ctx, source, consent)
}

func (d *Desktop) DeletePhoneBackup(language, caseID string) (bool, error) {
	if d.service == nil {
		return false, fmt.Errorf("operator configuration required")
	}
	return d.service.DeletePhoneBackupUsing(d.ctx, caseID, func() (bool, error) {
		answer, err := runtime.MessageDialog(d.ctx, runtime.MessageDialogOptions{
			Type: runtime.QuestionDialog, Title: dialogText(language, "backupDelete"),
			Message:       dialogText(language, "backupDeleteConfirm") + "\n\n" + caseID,
			DefaultButton: "No", CancelButton: "No",
		})
		return answer == "Yes", err
	})
}

// Sources exposes only public source health and provenance.
func (d *Desktop) Sources() ([]intelligence.Health, error) {
	if d.service == nil {
		return nil, fmt.Errorf("operator configuration required")
	}
	return d.service.SourceHealth(d.ctx), nil
}

// ReviewSource obtains the descriptor exclusively through a native owner chooser.
func (d *Desktop) ReviewSource(language string) (*investigation.SourceReview, error) {
	if d.service == nil {
		return nil, fmt.Errorf("operator configuration required")
	}
	path, err := runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "selectSource"), Filters: []runtime.FileFilter{{DisplayName: dialogText(language, "sourceDescriptor"), Pattern: "*.json"}}})
	if err != nil || path == "" {
		return nil, err
	}
	return d.service.ReviewSource(d.ctx, path)
}

func (d *Desktop) ConfirmSource(nonce, fingerprint string) error {
	if d.service == nil {
		return fmt.Errorf("operator configuration required")
	}
	return d.service.ConfirmSource(d.ctx, nonce, fingerprint)
}
func (d *Desktop) SelectSource(id string) error {
	if d.service == nil {
		return fmt.Errorf("operator configuration required")
	}
	return d.service.SelectSource(d.ctx, id)
}
func (d *Desktop) UpdateSource(id string) (intelligence.UpdateStatus, error) {
	if d.service == nil {
		return intelligence.UpdateStatus{}, fmt.Errorf("operator configuration required")
	}
	return d.service.UpdateSource(d.ctx, id)
}
func (d *Desktop) InstallSource(language, id string) (*intelligence.UpdateStatus, error) {
	if d.service == nil {
		return nil, fmt.Errorf("operator configuration required")
	}
	paths := make([]string, 0, 3)
	for _, key := range []string{"selectSourceMetadata", "selectSourcePayload", "selectSourceSignature"} {
		path, err := runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, key)})
		if err != nil || path == "" {
			return nil, err
		}
		paths = append(paths, path)
	}
	result, err := d.service.InstallSource(d.ctx, id, paths[0], paths[1], paths[2])
	return &result, err
}

// OpenLogs uses native owner-selected case/key paths, never webview-supplied paths.
func (d *Desktop) OpenLogs(language string) (*investigation.AuditPage, error) {
	return d.openLogs(language, false)
}

func (d *Desktop) OpenPendingLogs(language string) (*investigation.AuditPage, error) {
	return d.openLogs(language, true)
}

func (d *Desktop) openLogs(language string, pending bool) (*investigation.AuditPage, error) {
	if d.service == nil {
		return nil, fmt.Errorf("operator configuration required")
	}
	epoch := d.service.BeginLogSelection()
	title := "selectCase"
	if pending {
		title = "selectPendingCase"
	}
	root, err := runtime.OpenDirectoryDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, title)})
	if err != nil || root == "" {
		return nil, err
	}
	key, err := runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "selectKey"), Filters: []runtime.FileFilter{{DisplayName: dialogText(language, "ownerKey"), Pattern: "*.key"}}})
	if err != nil || key == "" {
		return nil, err
	}
	load := d.service.LoadSelectedLogs
	if pending {
		load = d.service.LoadSelectedPendingLogs
	}
	page, err := load(d.ctx, root, key, epoch)
	if err != nil {
		return nil, err
	}
	return &page, nil
}
func (d *Desktop) QueryLogs(filter audit.Filter) (investigation.AuditPage, error) {
	if d.service == nil {
		return investigation.AuditPage{}, fmt.Errorf("operator configuration required")
	}
	return d.service.QueryLogs(filter)
}
func (d *Desktop) ClearLogs() {
	if d.service != nil {
		d.service.ClearLogs()
	}
}

func (d *Desktop) ExportLogCase(language string) (string, error) {
	if d.service == nil {
		return "", fmt.Errorf("operator configuration required")
	}
	return d.service.ExportLogCaseUsing(d.ctx, d.chooseCaseExport(language, "exportLogCase", "guard-complete-case.zip"))
}

func main() {
	app := &Desktop{}
	e := wails.Run(&options.App{
		Title:         "guard",
		Width:         1280,
		Height:        860,
		MinWidth:      960,
		MinHeight:     680,
		AssetServer:   &assetserver.Options{Assets: assets},
		OnStartup:     app.startup,
		OnBeforeClose: app.beforeClose,
		Bind:          []interface{}{desktopBinding(app)},
	})
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
