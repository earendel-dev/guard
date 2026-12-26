package modules

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/policy"
	"github.com/earendel-dev/guard/core/process"
	workers "github.com/earendel-dev/guard/modules"
)

// The iOS import surface requires the reviewed SQLite handling fix
// in GHSA-x4x2-5vgm-6p38. A version string alone is insufficient.
const MVTReviewedVersion = "2026.12.17"
const MVTReviewedSHA256 = "0f0fb63ec3cce57ac096c42b2591637dadfe706bda97240dbc312756a04e21a3"

type MVTConfig struct {
	Script  string                `json:"script"`
	SHA256  string                `json:"sha256"`
	Version string                `json:"version"`
	Runtime process.PythonRuntime `json:"runtime"`
}

// MVTResponse retains every generated output and bounded diagnostic, not only detections.
type MVTResponse struct {
	Intrusion               *IntrusionLogsSummary         `json:"intrusion,omitempty"`
	AndroidQF               *AndroidQFSummary             `json:"androidqf,omitempty"`
	Bugreport               *BugreportSummary             `json:"bugreport,omitempty"`
	Executed                bool                          `json:"executed"`
	Backup                  *IOSBackupSummary             `json:"backup,omitempty"`
	FilesystemRoot          string                        `json:"filesystem_root,omitempty"`
	BrowserOriginals        map[string]IOSBrowserOriginal `json:"browser_originals,omitempty"`
	SafariOriginals         *IOSSafariOriginals           `json:"safari_originals,omitempty"`
	Mode                    string                        `json:"mode"`
	Schema                  int                           `json:"schema"`
	Status                  string                        `json:"status"`
	Version                 string                        `json:"version"`
	Inputs                  map[string]string             `json:"inputs"`
	JoinedBootHistories     int                           `json:"joined_boot_histories,omitempty"`
	JoinedSecureProfiles    int                           `json:"joined_secure_profiles,omitempty"`
	UnsupportedSettingLines int                           `json:"unsupported_setting_lines"`
	UnsupportedPackageLines int                           `json:"unsupported_package_lines"`
	PackageCoverage         *MVTPackageCoverage           `json:"package_coverage,omitempty"`
	Outputs                 map[string]string             `json:"outputs"`
	Log                     string                        `json:"log"`
	LogTruncated            bool                          `json:"log_truncated"`
	Findings                []model.Finding               `json:"findings"`
	Limitations             []string                      `json:"limitations"`
	Isolation               string                        `json:"isolation"`
}

type MVTPackageCoverage struct {
	VerifiedCertificates int `json:"verified_certificates,omitempty"`
	CapturedAPKFiles     int `json:"captured_apk_files,omitempty"`
	Packages             int `json:"packages"`
	ReportedInstallers   int `json:"reported_installers"`
	InvalidInstallerRows int `json:"invalid_installer_rows"`
}

type BugreportSummary struct {
	PrimaryPath     string `json:"primary_path"`
	Artifact        string `json:"artifact"`
	ArchiveSHA256   string `json:"archive_sha256"`
	TimestampSource string `json:"timestamp_source"`
}

type IOSBackupRecord struct {
	FileID       string `json:"file_id"`
	Domain       string `json:"domain"`
	RelativePath string `json:"relative_path"`
	Flags        int    `json:"flags"`
	Status       string `json:"status"`
	Artifact     string `json:"artifact,omitempty"`
}

type IOSBackupSummary struct {
	Schema            int               `json:"schema"`
	Encrypted         bool              `json:"encrypted"`
	ManifestAssessed  bool              `json:"manifest_assessed"`
	SnapshotState     string            `json:"snapshot_state"`
	Device            map[string]string `json:"device"`
	ManifestRecords   []IOSBackupRecord `json:"manifest_records"`
	MissingFiles      int               `json:"missing_files"`
	Status            string            `json:"status"`
	ControlArtifacts  map[string]string `json:"control_artifacts"`
	UnlistedArtifacts []string          `json:"unlisted_artifacts"`
	DecryptionReceipt string            `json:"decryption_receipt,omitempty"`
}

type IOSBrowserOriginal struct {
	Artifact string   `json:"artifact"`
	SHA256   string   `json:"sha256"`
	Status   string   `json:"status"`
	Keys     []string `json:"keys"`
}

type IOSSafariOriginals struct {
	Sources      map[string]map[string]IOSBrowserOriginal `json:"sources"`
	LimitReached bool                                     `json:"limit_reached,omitempty"`
}

// MVTAPKFile is exact digest metadata for a caller-verified preserved APK.
// Package association retains the acquisition source's identity claim.
// MVTCertificate uses the field names consumed by MVT AQFPackages.
type MVTCertificate struct {
	MD5    string `json:"Md5"`
	SHA1   string `json:"Sha1"`
	SHA256 string `json:"Sha256"`
}

type MVTAPKFile struct {
	Certificate *MVTCertificate `json:"certificate,omitempty"`
	Package     string          `json:"package"`
	Artifact    string          `json:"artifact"`
	SHA256      string          `json:"sha256"`
}

var mvtArtifactName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$`)

const MVTAPKDigestEntries = 4096

// RunMVT adapts only documented captured metadata; all other acquisition scope stays missing.
func RunMVT(ctx context.Context, python, pythonHash string, config MVTConfig, profile *process.SandboxConfig, bundle json.RawMessage, artifacts map[string]string) (MVTResponse, error) {
	return RunMVTWithAPKs(ctx, python, pythonHash, config, profile, bundle, artifacts, nil)
}

// RunMVTWithAPKs supplies linked digest records without exposing host APK paths.
func RunMVTWithAPKs(ctx context.Context, python, pythonHash string, config MVTConfig, profile *process.SandboxConfig, bundle json.RawMessage, artifacts map[string]string, files []MVTAPKFile) (MVTResponse, error) {
	if len(files) > MVTAPKDigestEntries {
		return MVTResponse{}, errors.New("MVT APK metadata exceeds profile bounds")
	}
	seen := map[string]bool{}
	for _, file := range files {
		decoded, err := hex.DecodeString(file.SHA256)
		if !policy.ValidPackageID(file.Package) || !mvtArtifactName.MatchString(file.Artifact) || seen[file.Artifact] || err != nil || len(decoded) != 32 || file.SHA256 != strings.ToLower(file.SHA256) {
			return MVTResponse{}, errors.New("invalid or ambiguous preserved APK digest metadata")
		}
		if cert := file.Certificate; cert != nil {
			for i, value := range []string{cert.MD5, cert.SHA1, cert.SHA256} {
				if len(value) != []int{32, 40, 64}[i] || value != strings.ToLower(value) {
					return MVTResponse{}, errors.New("invalid MVT certificate fingerprint")
				}
				if _, err := hex.DecodeString(value); err != nil {
					return MVTResponse{}, errors.New("invalid MVT certificate encoding")
				}
			}
		}
		seen[file.Artifact] = true
	}
	selected := map[string]string{}
	inputs := map[string]string{}
	for name, source := range map[string]string{"properties": "getprop.txt", "packages": "packages.json", "settings-global": "live/settings_global.txt", "settings-secure": "live/settings_secure.txt", "settings-system": "live/settings_system.txt", "processes": "live/ps.txt"} {
		if data, ok := artifacts[name]; ok {
			selected[name] = data
			inputs[source] = name + ".txt"
		}
	}
	if len(selected) == 0 {
		return MVTResponse{}, errors.New("no eligible MVT metadata captured")
	}
	if len(files) > 0 {
		if _, ok := selected["packages"]; !ok {
			return MVTResponse{}, errors.New("MVT APK metadata requires a captured package inventory")
		}
		inputs["guard/apk_metadata.json"] = "apk.inventory.json"
	}
	histories := 0
	if raw, ok := selected["properties"]; ok {
		selected["properties"], histories = adaptBootHistories(raw)
	}
	joined := 0
	if raw, ok := selected["settings-secure"]; ok {
		selected["settings-secure"], joined = adaptSecureProfiles(raw)
	}
	result, err := runMVTRequest(ctx, python, pythonHash, config, profile, inputRequest{Schema: 1, Bundle: bundle, Artifacts: selected, APKFiles: files}, inputs, nil, "METADATA_ADAPTER")
	result.JoinedBootHistories = histories
	result.JoinedSecureProfiles = joined
	return result, err
}

// RunMVTImported submits the entire captured input archive without host folder mounts or JSON sampling.
func RunMVTImported(ctx context.Context, python, pythonHash string, config MVTConfig, profile *process.SandboxConfig, bundle json.RawMessage, inputs, hashes map[string]string, archive *process.EvidenceArchive) (MVTResponse, error) {
	return runMVTImportedFormat(ctx, python, pythonHash, config, profile, bundle, inputs, hashes, archive, "androidqf", "ANDROIDQF_IMPORT", false)
}

func RunMVTIOSBackup(ctx context.Context, python, pythonHash string, config MVTConfig, profile *process.SandboxConfig, bundle json.RawMessage, inputs, hashes map[string]string, archive *process.EvidenceArchive) (MVTResponse, error) {
	return runMVTImportedFormat(ctx, python, pythonHash, config, profile, bundle, inputs, hashes, archive, "ios-backup", "IOS_BACKUP_IMPORT", false)
}

func RunMVTIOSDecryptedBackup(ctx context.Context, python, pythonHash string, config MVTConfig, profile *process.SandboxConfig, bundle json.RawMessage, inputs, hashes map[string]string, archive *process.EvidenceArchive) (MVTResponse, error) {
	return runMVTImportedFormat(ctx, python, pythonHash, config, profile, bundle, inputs, hashes, archive, "ios-backup", "IOS_BACKUP_IMPORT", true)
}

func RunMVTIOSFilesystem(ctx context.Context, python, pythonHash string, config MVTConfig, profile *process.SandboxConfig, bundle json.RawMessage, inputs, hashes map[string]string, archive *process.EvidenceArchive) (MVTResponse, error) {
	return runMVTImportedFormat(ctx, python, pythonHash, config, profile, bundle, inputs, hashes, archive, "ios-filesystem", "IOS_FILESYSTEM_IMPORT", false)
}

func RunIOSBackupMetadata(ctx context.Context, python, pythonHash string, config MVTConfig, profile *process.SandboxConfig, inputs, hashes map[string]string, archive *process.EvidenceArchive, decryptionReceipt bool) (MVTResponse, error) {
	return runMVTImportedFormat(ctx, python, pythonHash, config, profile, nil, inputs, hashes, archive, "ios-backup-metadata", iosBackupMetadataMode, decryptionReceipt)
}

func RunMVTIntrusionLogs(ctx context.Context, python, pythonHash string, config MVTConfig, profile *process.SandboxConfig, bundle json.RawMessage, inputs, hashes map[string]string, archive *process.EvidenceArchive) (MVTResponse, error) {
	if archive == nil || len(inputs) == 0 || len(inputs) > 4096 || len(hashes) != len(inputs) {
		return MVTResponse{}, errors.New("complete intrusion log inventory required")
	}
	return runMVTRequest(ctx, python, pythonHash, config, profile, inputRequest{Schema: 1, Mode: "intrusion-logs", Bundle: bundle, Artifacts: map[string]string{}, Inputs: inputs, ArtifactHashes: hashes, ArchiveSHA256: archive.SHA256()}, inputs, archive, "INTRUSION_LOGS_IMPORT")
}

func RunMVTBugreport(ctx context.Context, python, pythonHash string, config MVTConfig, profile *process.SandboxConfig, bundle json.RawMessage, inputs, hashes map[string]string, archive *process.EvidenceArchive) (MVTResponse, error) {
	if archive == nil || len(inputs) == 0 || len(inputs) > 4096 || len(hashes) != len(inputs) {
		return MVTResponse{}, errors.New("complete bugreport ZIP inventory required")
	}
	return runMVTRequest(ctx, python, pythonHash, config, profile, inputRequest{Schema: 1, Mode: "bugreport", Bundle: bundle, Artifacts: map[string]string{}, Inputs: inputs, ArtifactHashes: hashes, ArchiveSHA256: archive.SHA256()}, inputs, archive, "BUGREPORT_IMPORT")
}

func runMVTImportedFormat(ctx context.Context, python, pythonHash string, config MVTConfig, profile *process.SandboxConfig, bundle json.RawMessage, inputs, hashes map[string]string, archive *process.EvidenceArchive, requestMode, responseMode string, decryptionReceipt bool) (MVTResponse, error) {
	maxInputs := 4096
	if archive != nil && archive.IsTree() {
		if requestMode != "ios-backup" && requestMode != "ios-backup-metadata" && requestMode != "ios-filesystem" {
			return MVTResponse{}, errors.New("read-only evidence tree unsupported for this analyzer")
		}
		maxInputs = 24576
	}
	if archive == nil || len(inputs) == 0 || len(inputs) > maxInputs || len(hashes) != len(inputs) {
		return MVTResponse{}, errors.New("invalid imported MVT inventory")
	}
	for path, artifact := range inputs {
		if path == "" || artifact == "" || len(hashes[path]) != 64 {
			return MVTResponse{}, errors.New("incomplete imported MVT mapping")
		}
	}
	return runMVTRequest(ctx, python, pythonHash, config, profile, inputRequest{Schema: 1, Mode: requestMode, Bundle: bundle, Artifacts: map[string]string{}, Inputs: inputs, ArtifactHashes: hashes, ArchiveSHA256: archive.SHA256(), EvidenceTree: archive.IsTree(), IOSDecryptionReceipt: decryptionReceipt}, inputs, archive, responseMode)
}

func runMVTRequest(ctx context.Context, python, pythonHash string, config MVTConfig, profile *process.SandboxConfig, request inputRequest, expected map[string]string, archive *process.EvidenceArchive, mode string) (MVTResponse, error) {
	var response MVTResponse
	if strings.HasPrefix(request.Mode, "ios-") && (config.Version != MVTReviewedVersion || (config.Runtime.SHA256 != MVTReviewedSHA256 && !workers.MatchesDigest("mvt", config.SHA256))) {
		return response, errors.New("iOS input requires the reviewed MVT security update")
	}
	if profile == nil || config.Version == "" {
		return response, errors.New("MVT requires an enrolled isolated runtime and explicit version")
	}
	actual, err := integrity.Digest(python)
	if err != nil || actual != pythonHash || len(pythonHash) != 64 {
		return response, errors.New("MVT interpreter integrity mismatch")
	}
	const inputLimit = 24 << 20
	input, err := encodeInput(request, inputLimit)
	if err != nil {
		return response, err
	}
	limits := process.PythonLimits{MemoryMiB: 512, CPUSeconds: 30, OutputBytes: 4 << 20, Timeout: time.Minute}
	var out process.Result
	if mode == "METADATA_ADAPTER" && len(request.APKFiles) > 1024 {
		limits.OutputBytes = 24 << 20
		out = process.RunPythonAndroidQFPluginSandbox(ctx, *profile, python, pythonHash, config.Script, config.SHA256, input, limits, config.Runtime)
	} else if archive == nil {
		out = process.RunPythonPluginSandbox(ctx, *profile, python, pythonHash, config.Script, config.SHA256, input, limits, config.Runtime)
	} else if mode == "ANDROIDQF_IMPORT" || mode == "IOS_FILESYSTEM_IMPORT" || request.EvidenceTree {
		limits.OutputBytes = 24 << 20
		out = process.RunPythonExtendedEvidenceSandbox(ctx, *profile, python, pythonHash, config.Script, config.SHA256, input, limits, config.Runtime, archive)
	} else {
		out = process.RunPythonEvidenceSandbox(ctx, *profile, python, pythonHash, config.Script, config.SHA256, input, limits, config.Runtime, archive)
	}
	if out.Err != nil || out.Truncated {
		return response, workerFailure("mvt", out, errors.New("MVT or its selected sandbox failed or exceeded limits"))
	}
	if err = json.Unmarshal(out.Output, &response); err != nil {
		return response, workerFailure("mvt", out, err)
	}
	iosBackup := mode == "IOS_BACKUP_IMPORT" || mode == iosBackupMetadataMode
	needsEngineOutputs := !iosBackup || response.Executed
	if !iosBackup && !response.Executed {
		return response, workerFailure("mvt", out, errors.New("MVT execution accounting missing"))
	}
	if response.UnsupportedSettingLines < 0 || response.Schema != 1 || response.Mode != mode || response.Status != "PARTIAL" || response.Version != config.Version || len(response.Inputs) != len(expected) || response.UnsupportedPackageLines < 0 || len(response.Outputs) > 128 || len(response.Findings) > 10000 || needsEngineOutputs && response.Outputs["info.json"] == "" {
		return response, workerFailure("mvt", out, errors.New("MVT response scope or version invalid"))
	}
	for source, destination := range response.Inputs {
		if wanted, ok := expected[source]; !ok || wanted != destination {
			return response, errors.New("MVT input mapping outside captured metadata")
		}
	}
	if len(request.APKFiles) > 0 && response.PackageCoverage == nil {
		return response, workerFailure("mvt", out, errors.New("MVT APK digest execution accounting missing"))
	}
	if coverage := response.PackageCoverage; coverage != nil {
		expectedCertificates := 0
		for _, file := range request.APKFiles {
			if file.Certificate != nil {
				expectedCertificates++
			}
		}
		if coverage.VerifiedCertificates != expectedCertificates {
			return response, errors.New("MVT signer coverage mismatch")
		}
		if mode != "METADATA_ADAPTER" || expected["packages.json"] != "packages.txt" || response.Outputs["guard.metadata.packages.json"] == "" ||
			coverage.Packages < 0 || coverage.ReportedInstallers < 0 || coverage.ReportedInstallers > coverage.Packages || coverage.InvalidInstallerRows < 0 || coverage.CapturedAPKFiles != len(request.APKFiles) {
			return response, workerFailure("mvt", out, errors.New("MVT metadata package coverage invalid"))
		}
	}
	seen := map[string]bool{}
	allowed := map[string]bool{}
	if mode == "METADATA_ADAPTER" {
		allowed["mvt.input-manifest.json"] = true
	}
	for _, artifact := range expected {
		allowed[artifact] = true
	}
	if mode == "ANDROIDQF_IMPORT" {
		allowed["androidqf.import.json"] = true
		if err := validateAndroidQFSummary(response, expected); err != nil {
			return response, workerFailure("mvt-androidqf", out, err)
		}
	}
	if mode == "INTRUSION_LOGS_IMPORT" {
		allowed["intrusion.import.json"] = true
		if err := ValidateIntrusionSummary(response, expected); err != nil {
			return response, workerFailure("mvt-intrusion", out, err)
		}
	}
	if mode == "BUGREPORT_IMPORT" {
		b := response.Bugreport
		if b == nil || archive == nil || expected[b.PrimaryPath] == "" || expected[b.PrimaryPath] != b.Artifact || b.ArchiveSHA256 != archive.SHA256() || b.TimestampSource != "ORIGINAL_ZIP_DEVICE_WALLCLOCK" {
			return response, workerFailure("mvt-bugreport", out, errors.New("invalid original bugreport accounting"))
		}
		allowed["bugreport.import.json"] = true
	}
	if iosBackup {
		allowed["ios.import.json"] = true
		if err := ValidateIOSBackupSummary(response, allowed); err != nil {
			return response, workerFailure("mvt-ios", out, err)
		}
		if request.IOSDecryptionReceipt != (response.Backup.DecryptionReceipt != "") ||
			!IOSReceiptMatchesInventory(response.Backup, expected) {
			return response, workerFailure("mvt-ios", out, errors.New("MVT decryption receipt is outside the authorized captured copy"))
		}
	}
	if mode == "IOS_FILESYSTEM_IMPORT" {
		root := iosFilesystemRoot(expected)
		if root == "" || response.FilesystemRoot != root || response.Backup != nil {
			return response, workerFailure("mvt-ios-filesystem", out, errors.New("iOS filesystem root does not match the captured export"))
		}
		allowed["ios-filesystem.import.json"] = true
	}
	if err := ValidateIOSBrowserOriginals(response, request.ArtifactHashes); err != nil {
		return response, workerFailure("mvt-ios", out, err)
	}
	for _, finding := range response.Findings {
		if !allowed[finding.Artifact] || finding.ID == "" || seen[finding.ID] {
			return response, errors.New("MVT finding outside input scope or duplicated")
		}
		seen[finding.ID] = true
	}
	response.Isolation = "LINUX_NAMESPACE_SECCOMP_RLIMIT"
	return response, nil
}

// iosFilesystemRoot accepts a direct private/var tree or a single wrapping
// directory. An export with multiple possible roots has no reviewed layout.
func iosFilesystemRoot(inputs map[string]string) string {
	root := ""
	for name := range inputs {
		parts := strings.SplitN(name, "/", 4)
		candidate := ""
		switch {
		case len(parts) >= 3 && parts[0] == "private" && parts[1] == "var":
			candidate = "."
		case len(parts) == 4 && parts[1] == "private" && parts[2] == "var":
			candidate = parts[0]
		}
		if candidate != "" {
			if root != "" && root != candidate {
				return ""
			}
			root = candidate
		}
	}
	return root
}
