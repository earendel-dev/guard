package investigation

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	workers "github.com/earendel-dev/guard/modules"
)

const (
	apkRuntimeBaseSHA256    = "318c2977a6a4570dfe5df1dde4e542abb1f8fe7013206af2499940c2158a158a"
	apkRuntime51SHA256      = "6dcecf31c45b7f11371e132cc8b0f9a833b884bfd489c352dabb9cd3026311e7"
	apkRuntime511SHA256     = "822b53b21146502e17e66e9d6fcc8e24cb2ac620d276153d2fe5e2a0771e7cdb"
	apkRotationProbeSHA256  = "5d6554386a76c453499b6bb6e3a4b183eb5098f89058fedbec101c39588edc6b"
	apkPreviewProbeSHA256   = "a40f823ac90d7ff366157923c689fc0eb14956354af647644b3148fc1ca3fe70"
	apkStampProbeSHA256     = "c8994015f29817823e13063bc96f22c50d38e3bdc4df7e039f37bf31ec551603"
	apkStampProbeAncestor   = "fb5dbd3c669af9fc236c6991e6387b7f11ff0590997f22d0f5c74ff40e04fca8"
	apkStampProbeSigner     = "681b0e56a796350c08647352a4db800cc44b2adc8f4c72fa350bd05d4d50264d"
	apkDSAProbeSHA256       = "76ef80372b2533d606d509e0930a107eb1ca6a69ba045aa422af5549a00af229"
	apkDSAProbeSignerSHA256 = "97cce0bab292c2d5afb9de90e1810b41a5d25c006a10d10982896aa12ab35a9e"
)

type APKSignatureRefreshResult struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// RefreshAPKSignatureRuntime activates a reviewed worker and dependency archive
// together, after exercising them with known public test inputs in isolation.
func RefreshAPKSignatureRuntime(parent context.Context, c Config, candidate string) (APKSignatureRefreshResult, error) {
	var result APKSignatureRefreshResult
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() == 0 ||
		c.APKSignatures == nil || !c.APKSignatures.ReviewedScript() || c.PythonSandbox == nil ||
		c.ConfigSHA256 == "" || !filepath.IsAbs(c.ConfigPath) {
		return result, errors.New("APK runtime refresh requires an enrolled unprivileged Linux amd64 owner profile")
	}
	if configurationIntegrityBlocked(c) {
		return result, errors.New("owner profile has an integrity stop")
	}
	if path, err := filepath.EvalSymlinks(c.ConfigPath); err != nil || path != c.ConfigPath {
		return result, errors.New("APK runtime refresh requires a canonical owner configuration")
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	active := *c.APKSignatures
	script, err := integrity.SampleFileLimit(ctx, active.Script, 1<<20)
	if err != nil || script.SHA256 != active.SHA256 {
		return result, errors.New("active APK verifier script failed verification")
	}
	current, err := integrity.SampleFileLimit(ctx, active.Runtime.Archive, 128<<20)
	if err != nil || current.SHA256 != active.Runtime.SHA256 {
		return result, errors.New("active APK verifier runtime failed verification")
	}
	workerSHA256, err := workers.Digest("apk-signatures")
	if err != nil {
		return result, err
	}
	var nextVersion, nextSHA256 string
	switch {
	case active.RuntimeVersion() == modules.APKSignatureCryptography511 && current.SHA256 == apkRuntime511SHA256:
		if active.SHA256 == workerSHA256 {
			return APKSignatureRefreshResult{"UP_TO_DATE", modules.APKSignatureCryptography511, apkRuntime511SHA256}, nil
		}
		nextVersion, nextSHA256 = modules.APKSignatureCryptography511, apkRuntime511SHA256
	case active.RuntimeVersion() == modules.APKSignatureCryptography51 && current.SHA256 == apkRuntime51SHA256:
		nextVersion, nextSHA256 = modules.APKSignatureCryptography511, apkRuntime511SHA256
	case active.RuntimeVersion() == modules.APKSignatureRuntime && current.SHA256 == apkRuntimeBaseSHA256:
		nextVersion, nextSHA256 = modules.APKSignatureCryptography51, apkRuntime51SHA256
	default:
		return result, errors.New("the enrolled APK verifier does not have a reviewed upgrade path")
	}
	if !filepath.IsAbs(candidate) {
		return result, errors.New("APK runtime candidate directory requires an absolute path")
	}
	root := filepath.Join(filepath.Dir(c.ConfigPath), "apk-signature-updates")
	if !disjointSourceStorage(root, c) {
		return result, errors.New("APK runtime update storage overlaps case or key storage")
	}
	if err := os.Mkdir(root, 0700); err != nil && !os.IsExist(err) {
		return result, err
	}
	if resolved, err := filepath.EvalSymlinks(root); err != nil || resolved != root || integrity.RestrictDirectory(root) != nil {
		return result, errors.New("invalid private APK runtime update directory")
	}
	release, err := configuration.TryMaintenanceLock(filepath.Join(root, "refresh.lock"))
	if err != nil {
		return result, err
	}
	defer release()
	config := active
	config.CryptographyVersion = nextVersion
	if current.SHA256 != nextSHA256 {
		config.Runtime.Archive = filepath.Join(root, "cryptography-"+nextVersion+".tar")
		config.Runtime.SHA256 = nextSHA256
		if err := stageReviewedUpdateFile(ctx, filepath.Join(candidate, "runtime.tar"), config.Runtime.Archive, config.Runtime.SHA256, 128<<20); err != nil {
			return result, err
		}
	}
	config.Script = filepath.Join(root, "apk-signatures-"+nextVersion+"-"+workerSHA256+".py")
	config.SHA256 = workerSHA256
	if err := stageReviewedUpdateFile(ctx, filepath.Join(candidate, "apk-signatures.py"), config.Script, config.SHA256, 1<<20); err != nil {
		return result, err
	}
	if err := verifyAPKSignatureRuntime(ctx, c, config, candidate); err != nil {
		return result, err
	}
	if configurationIntegrityBlocked(c) {
		return result, errors.New("owner profile has an integrity stop")
	}
	if err := persistAPKSignatureEnrollment(ctx, c, config); err != nil {
		return result, err
	}
	return APKSignatureRefreshResult{"UPDATED", nextVersion, nextSHA256}, nil
}

func verifyAPKSignatureRuntime(ctx context.Context, c Config, config modules.APKSignatureConfig, candidate string) error {
	inputs := map[string]string{}
	archive, err := process.NewEvidenceArchive(ctx, func(writer io.Writer) error {
		tarWriter := tar.NewWriter(writer)
		for _, fixture := range []struct{ name, hash string }{
			{"rotation.apk", apkRotationProbeSHA256}, {"preview.apk", apkPreviewProbeSHA256},
			{"stamp.apk", apkStampProbeSHA256}, {"dsa.apk", apkDSAProbeSHA256}, {"negative.apk", ""},
		} {
			data := []byte("Guard inert APK verification control\n")
			if fixture.hash != "" {
				var err error
				data, err = integrity.ReadFileBounded(filepath.Join(candidate, fixture.name), 32<<10)
				if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != fixture.hash {
					return errors.New("AOSP APK compatibility fixture failed verification")
				}
			}
			inputs[fixture.name] = fmt.Sprintf("%x", sha256.Sum256(data))
			if err := tarWriter.WriteHeader(&tar.Header{Name: fixture.name, Size: int64(len(data)), Mode: 0400, Format: tar.FormatUSTAR}); err != nil {
				return err
			}
			if _, err := tarWriter.Write(data); err != nil {
				return err
			}
		}
		return tarWriter.Close()
	})
	if err != nil {
		return err
	}
	defer archive.Close()
	rows, err := modules.RunAPKSignatures(ctx, c.Python, c.PythonSHA256, config, c.PythonSandbox, inputs, archive)
	if err != nil {
		return fmt.Errorf("APK candidate failed the isolated compatibility check: %w", err)
	}
	byName := make(map[string]modules.APKSignatureResult, len(rows))
	for _, row := range rows {
		byName[row.Artifact] = row
	}
	rotation, dsa, negative := byName["rotation.apk"], byName["dsa.apk"], byName["negative.apk"]
	if rotation.Status != "VERIFIED" || rotation.V3 == nil || rotation.V3.Status != "VERIFIED" ||
		rotation.V31Rotation == nil || rotation.V31Rotation.Status != "VERIFIED" || !rotation.HasAuthenticatedManifest() ||
		rotation.Manifest.Package != "android.appsecurity.cts.tinyapp" || rotation.Manifest.VersionCode == nil || *rotation.Manifest.VersionCode != 10 ||
		dsa.Status != "VERIFIED" || len(dsa.V2Signers) != 1 || dsa.V2Signers[0].CertificateSHA256 != apkDSAProbeSignerSHA256 ||
		negative.Status != "INVALID" || negative.Reason != "MISSING_OR_AMBIGUOUS_ZIP_END" {
		return errors.New("APK candidate produced unexpected compatibility results")
	}
	sdk := rotation.Manifest.SDK
	if sdk == nil || sdk.Status != "READ" || sdk.MinSDK == nil || *sdk.MinSDK != 23 ||
		sdk.TargetSDK == nil || *sdk.TargetSDK != 23 || sdk.MaxSDK != nil {
		return errors.New("APK candidate failed the authenticated manifest SDK check")
	}
	preview := byName["preview.apk"]
	if preview.V31Rotation == nil || preview.V31Rotation.Status != "VERIFIED" || preview.V31Rotation.Reason != "V31_DEVELOPMENT_TARGET_AND_LINEAGE_MATCH" ||
		preview.V31 == nil || len(preview.V31.Signers) != 1 || !preview.V31.Signers[0].TargetsDevelopmentRelease ||
		*preview.V31.Signers[0].MinSDK != 32 || !preview.HasAuthenticatedManifest() {
		return errors.New("APK candidate failed the development SDK rotation check")
	}
	stamp := byName["stamp.apk"].SourceStamp
	if stamp == nil || stamp.Status != "PARTIAL" || stamp.CertificateSHA256 != apkStampProbeSigner ||
		len(stamp.Lineage) != 2 || stamp.Lineage[0].CertificateSHA256 != apkStampProbeAncestor ||
		stamp.Lineage[1].CertificateSHA256 != apkStampProbeSigner || len(stamp.VerifiedSchemes) != 2 ||
		stamp.VerifiedSchemes[0] != 2 || stamp.VerifiedSchemes[1] != 3 {
		return errors.New("APK candidate failed the source stamp and rotation check")
	}
	return nil
}

func persistAPKSignatureEnrollment(ctx context.Context, c Config, config modules.APKSignatureConfig) error {
	data, err := integrity.ReadFileBounded(c.ConfigPath, 1<<20)
	if err != nil {
		return err
	}
	var original struct {
		APK map[string]json.RawMessage `json:"apk_signatures"`
	}
	var runtime map[string]json.RawMessage
	if json.Unmarshal(data, &original) != nil || original.APK == nil ||
		json.Unmarshal(original.APK["runtime"], &runtime) != nil || runtime == nil {
		return errors.New("invalid owner APK signature enrollment")
	}
	runtime["archive"], _ = json.Marshal(config.Runtime.Archive)
	runtime["sha256"], _ = json.Marshal(config.Runtime.SHA256)
	original.APK["runtime"], _ = json.Marshal(runtime)
	original.APK["script"], _ = json.Marshal(config.Script)
	original.APK["sha256"], _ = json.Marshal(config.SHA256)
	original.APK["cryptography_version"], _ = json.Marshal(config.CryptographyVersion)
	_, err = persistOwnerFields(ctx, c, map[string]any{"apk_signatures": original.APK})
	return err
}
