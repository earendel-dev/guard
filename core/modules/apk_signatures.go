package modules

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/earendel-dev/guard/core/process"
	workers "github.com/earendel-dev/guard/modules"
)

const APKSignatureProfile = "APK_SIGNATURE_V2_V3_V31_MANIFEST"
const APKSignatureRuntime = "50.0.0"
const APKSignatureCryptography51 = "51.0.0"
const APKSignatureCryptography511 = "51.0.1"

// This worker can remain installed while a profile uses the reviewed 50.0.0 runtime.
const legacyAPKSignatureScriptSHA256 = "003ac086320eef70709048003227d7484471c4357f2bb92d8796a7d336e7a045"

// The previous worker accepts historical runtimes through 51.0.0.
const apkSignatureScript51SHA256 = "f85385c61fe3e09a238581aa3d9f2df75671aed573730072608b97a075389e61"

// This worker accepts 51.0.1 and represents development targets as unassessed.
const apkSignatureScript511SHA256 = "16a4e40509dda9cf1d9593d29cba51caca0491874ce5f6102d0c04ec789973be"

// This worker verifies release and development APK signers without source stamps.
const apkSignaturePreviewScriptSHA256 = "29022b4e7ef945cb00c0e2e2fff6c484ea2404a728ab5531a0ac990bb0e58621"

// The first Source Stamp worker leaves stamp certificate rotation unassessed.
const apkSignatureStampScriptSHA256 = "648700abb7862c71cf68a04b9b1b4aa74a02692e084e72d5a356c966c0187bae"

// The stamp lineage worker predates the authenticated uses-sdk inventory.
const apkSignatureStampLineageScriptSHA256 = "5657daa4586304a5d92525c0bd7317446ab8e6c100357fa1e0d68ad40263b226"

// The uses-sdk worker handles APKs through the original 32 MiB profile.
const apkSignatureSDKScriptSHA256 = "24cc40d2318bd86511399d80c6fe9600ba4b7c3826ccd278097f44f67115960b"

const apkSignature128ScriptSHA256 = "bf796d366bb44b4a3a7956aacd03d974838df1fab45c120f64856fdf29fe9e72"
const apkSignatureMappedScriptSHA256 = "7781a896e22dcd8b674f60f5b5e1ba9cd64830f91a21deddfc1e2a23396d6320"
const apkSignatureSeekableScriptSHA256 = "4fbbb39b6c3229105cd56f2b83f43d45bef0f85d68033dec1c256c678ace0155"
const apkSignatureFileScriptSHA256 = "ff071a93cbaab4b524b06be10e0dbc365cf8e0eab59fd83272d945393b082cc6"

// Last verifier before APK Verity. Preserve both line endings for enrolled profiles.
const apkPreVeritySHA256 = "6aed0d586c65da0e46f0a6c75f30119522741eb939a7adce88d164cd917a3353"
const apkPreSHA1 = "7bde720e8db0c6b3a190f59f5ad2c40a6ee30a5b87af37b84b5db596ce141313"
const apkPreSHA1CRLF = "7d5dd8e85fc48c3e4ce246a64e8bcbb3cf687d5c22d4bf48ab97e94335b378a2"
const apkPreVerityCRLF = "a55da66c87dd6bea3f2f98ba414a6001e7a144fd0a9d958d50c154bf50b48119"

const MaxLargeAPKSignatureBytes = 128 << 20

type APKSignatureConfig struct {
	Script              string                `json:"script"`
	SHA256              string                `json:"sha256"`
	Runtime             process.PythonRuntime `json:"runtime"`
	CryptographyVersion string                `json:"cryptography_version,omitempty"`
}

type APKV2Signer struct {
	CertificateSHA1     string   `json:"certificate_sha1,omitempty"`
	CertificateMD5      string   `json:"certificate_md5,omitempty"`
	CertificateSHA256   string   `json:"certificate_sha256"`
	EmbeddedChainSHA256 []string `json:"embedded_chain_sha256"`
	Algorithms          []uint16 `json:"algorithms"`
}

type APKSignatureResult struct {
	Artifact           string          `json:"artifact"`
	SHA256             string          `json:"sha256"`
	Status             string          `json:"status"`
	Reason             string          `json:"reason"`
	HigherSchemeBlocks []string        `json:"higher_scheme_blocks"`
	V2Signers          []APKV2Signer   `json:"v2_signers"`
	V3                 *APKV3Block     `json:"v3,omitempty"`
	V31                *APKV3Block     `json:"v31,omitempty"`
	V31Rotation        *APKRotation    `json:"v31_rotation,omitempty"`
	Manifest           *APKManifest    `json:"manifest,omitempty"`
	SourceStamp        *APKSourceStamp `json:"source_stamp,omitempty"`
}

type APKSourceStamp struct {
	Status               string             `json:"status"`
	Reason               string             `json:"reason"`
	CertificateSHA256    string             `json:"certificate_sha256,omitempty"`
	VerifiedSchemes      []uint32           `json:"verified_schemes,omitempty"`
	UnassessedSchemes    []uint32           `json:"unassessed_schemes,omitempty"`
	UnassessedAttributes bool               `json:"unassessed_attributes,omitempty"`
	TimestampEpoch       string             `json:"timestamp_epoch,omitempty"`
	Lineage              []APKLineageMember `json:"lineage,omitempty"`
}

type APKManifest struct {
	Status            string          `json:"status"`
	Reason            string          `json:"reason"`
	SHA256            string          `json:"sha256,omitempty"`
	Package           string          `json:"package,omitempty"`
	Split             string          `json:"split,omitempty"`
	VersionCode       *uint32         `json:"version_code,omitempty"`
	VersionCodeMajor  *uint32         `json:"version_code_major,omitempty"`
	VersionUnresolved bool            `json:"version_unresolved,omitempty"`
	SDK               *APKManifestSDK `json:"sdk,omitempty"`
}

type APKManifestSDK struct {
	Status           string   `json:"status"`
	Reason           string   `json:"reason"`
	MinSDK           *uint32  `json:"min_sdk,omitempty"`
	TargetSDK        *uint32  `json:"target_sdk,omitempty"`
	MaxSDK           *uint32  `json:"max_sdk,omitempty"`
	UnresolvedFields []string `json:"unresolved_fields,omitempty"`
}

type APKRotation struct {
	Status string `json:"status"`
	Reason string `json:"reason"`
}

type APKV3Block struct {
	Status  string        `json:"status"`
	Reason  string        `json:"reason"`
	Signers []APKV3Signer `json:"signers"`
}

type APKV3Signer struct {
	APKV2Signer
	MinSDK                    *uint32            `json:"min_sdk"`
	MaxSDK                    *uint32            `json:"max_sdk"`
	AdvertisedV31MinSDK       *uint32            `json:"advertised_v31_min_sdk,omitempty"`
	Lineage                   []APKLineageMember `json:"lineage,omitempty"`
	TargetsDevelopmentRelease bool               `json:"targets_development_release,omitempty"`
}

type APKLineageMember struct {
	CertificateSHA256 string `json:"certificate_sha256"`
	Flags             uint32 `json:"flags"`
}

type apkSignatureResponse struct {
	Schema       int                  `json:"schema"`
	Profile      string               `json:"profile"`
	Cryptography string               `json:"cryptography"`
	Artifacts    []APKSignatureResult `json:"artifacts"`
}

var apkSHA1Fingerprint = regexp.MustCompile("^[a-f0-9]{40}$")
var apkLegacyFingerprint = regexp.MustCompile("^[a-f0-9]{32}$")
var apkSignerDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
var apkSignerReason = regexp.MustCompile(`^[A-Z_0-9]{1,64}$`)
var apkManifestPackage = regexp.MustCompile(`^(android|[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+)$`)
var apkManifestSplit = regexp.MustCompile(`^[a-zA-Z0-9_]+(\.[a-zA-Z0-9_]+)*$`)

func IsReviewedAPKSignatureRuntime(version string) bool {
	return version == APKSignatureRuntime || version == APKSignatureCryptography51 || version == APKSignatureCryptography511
}

func (c APKSignatureConfig) RuntimeVersion() string {
	if c.CryptographyVersion == "" {
		return APKSignatureRuntime
	}
	return c.CryptographyVersion
}

func (c APKSignatureConfig) ReviewedScript() bool {
	version := c.RuntimeVersion()
	if !filepath.IsAbs(c.Script) || !IsReviewedAPKSignatureRuntime(version) {
		return false
	}
	if version == APKSignatureRuntime && c.SHA256 == legacyAPKSignatureScriptSHA256 {
		return true
	}
	if version != APKSignatureCryptography511 && c.SHA256 == apkSignatureScript51SHA256 {
		return true
	}
	switch c.SHA256 {
	case apkSignatureScript511SHA256, apkSignaturePreviewScriptSHA256, apkSignatureStampScriptSHA256, apkSignatureStampLineageScriptSHA256, apkSignatureSDKScriptSHA256, apkSignature128ScriptSHA256, apkSignatureMappedScriptSHA256, apkSignatureSeekableScriptSHA256, apkSignatureFileScriptSHA256, apkPreVeritySHA256, apkPreVerityCRLF, apkPreSHA1, apkPreSHA1CRLF:
		return true
	}
	digest, err := workers.Digest("apk-signatures")
	return err == nil && c.SHA256 == digest
}

func (c APKSignatureConfig) SupportsLargeAPK() bool {
	return c.SHA256 == apkSignature128ScriptSHA256 || c.SHA256 == apkSignatureMappedScriptSHA256 ||
		c.SHA256 == apkSignatureSeekableScriptSHA256 || c.SupportsWholeAPK()
}

func (c APKSignatureConfig) SupportsWholeAPK() bool {
	digest, err := workers.Digest("apk-signatures")
	return c.SHA256 == apkPreSHA1 || c.SHA256 == apkPreSHA1CRLF || c.SHA256 == apkPreVeritySHA256 || c.SHA256 == apkPreVerityCRLF || c.SHA256 == apkSignatureFileScriptSHA256 || err == nil && c.SHA256 == digest
}

// RunAPKSignatures never grants the verifier a case key or an original host path.
func RunAPKSignatures(ctx context.Context, python, pythonHash string, config APKSignatureConfig, profile *process.SandboxConfig, inputs map[string]string, archive *process.EvidenceArchive) ([]APKSignatureResult, error) {
	maxArchive := int64(65 << 20)
	if archive != nil && archive.WholeAPK() {
		if len(inputs) != 1 || !config.SupportsWholeAPK() || archive.Size() <= MaxLargeAPKSignatureBytes {
			return nil, errors.New("invalid whole APK snapshot or verifier enrollment")
		}
		maxArchive = archive.Size()
	} else if len(inputs) == 1 && config.SupportsLargeAPK() {
		maxArchive = MaxLargeAPKSignatureBytes + 1<<20
	}
	if profile == nil || !config.ReviewedScript() || len(inputs) == 0 || len(inputs) > 64 || archive == nil || archive.Size() > maxArchive {
		return nil, errors.New("invalid APK signature enrollment or sealed input")
	}
	request := struct {
		Schema              int               `json:"schema"`
		Inputs              map[string]string `json:"inputs"`
		ArchiveSHA256       string            `json:"archive_sha256"`
		CryptographyVersion string            `json:"cryptography_version"`
		WholeAPK            bool              `json:"whole_apk,omitempty"`
	}{Schema: 1, Inputs: inputs, ArchiveSHA256: archive.SHA256(), CryptographyVersion: config.RuntimeVersion(), WholeAPK: archive.WholeAPK()}
	input, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	limits := process.PythonLimits{MemoryMiB: 512, CPUSeconds: 20, OutputBytes: 1 << 20, Timeout: 45 * time.Second}
	out := process.RunPythonEvidenceSandbox(ctx, *profile, python, pythonHash, config.Script, config.SHA256, input, limits, config.Runtime, archive)
	if out.Err != nil || out.Truncated {
		return nil, workerFailure("apk-signatures", out, errors.Join(out.Err, errors.New("isolated APK verification did not produce a complete response")))
	}
	sdkRequired := config.SupportsLargeAPK() || config.SHA256 == apkSignatureSDKScriptSHA256
	stampRequired := sdkRequired || config.SHA256 == apkSignatureStampLineageScriptSHA256 || config.SHA256 == apkSignatureStampScriptSHA256
	rows, err := decodeAPKSignatures(out.Output, inputs, config.RuntimeVersion(), stampRequired, sdkRequired)
	if err != nil {
		return nil, workerFailure("apk-signatures", out, err)
	}
	return rows, nil
}

func decodeAPKSignatures(data []byte, inputs map[string]string, runtimeVersion string, stampRequired, sdkRequired bool) ([]APKSignatureResult, error) {
	var response apkSignatureResponse
	if json.Unmarshal(data, &response) != nil || response.Schema != 1 || response.Profile != APKSignatureProfile ||
		response.Cryptography != runtimeVersion || len(response.Artifacts) != len(inputs) {
		return nil, errors.New("APK verifier returned invalid schema or coverage")
	}
	seen := map[string]bool{}
	for i := range response.Artifacts {
		row := &response.Artifacts[i]
		if !apkSignerDigest.MatchString(row.SHA256) || inputs[row.Artifact] != row.SHA256 || seen[row.Artifact] {
			return nil, errors.New("APK verifier returned an invalid evidence reference")
		}
		seen[row.Artifact] = true
		if err := row.validateSigningBlocks(); err != nil {
			return nil, err
		}
		if row.V31Rotation != nil {
			return nil, errors.New("invalid APK signature or lineage details")
		}
		if row.V31 != nil {
			rotation := verifyV31Rotation(row.V3, row.V31)
			row.V31Rotation = &rotation
		}
		workerVerifiedContents := row.Status == "VERIFIED" || row.V3 != nil && row.V3.Status == "VERIFIED" ||
			row.V31 != nil && row.V31.Status == "VERIFIED"
		if workerVerifiedContents != (row.Manifest != nil) || row.Manifest != nil && !validAPKManifest(*row.Manifest) {
			return nil, errors.New("invalid manifest metadata in the APK verifier response")
		}
		if sdkRequired && row.Manifest != nil && row.Manifest.Status == "READ" && row.Manifest.SDK == nil {
			return nil, errors.New("APK verifier omitted the uses-sdk result")
		}
		if !row.hasSignedContent() {
			row.Manifest = &APKManifest{Status: "NOT_ASSESSED", Reason: "NO_VERIFIED_SIGNED_CONTENT"}
		}
		if row.SourceStamp == nil && stampRequired || row.SourceStamp != nil && !row.validSourceStamp() {
			return nil, errors.New("invalid APK source stamp result")
		}
	}
	return response.Artifacts, nil
}

func (r APKSignatureResult) validSourceStamp() bool {
	stamp := r.SourceStamp
	if !apkSignerReason.MatchString(stamp.Reason) {
		return false
	}
	partial := len(stamp.UnassessedSchemes) > 0 || stamp.UnassessedAttributes
	switch stamp.Status {
	case "VERIFIED":
		if partial || stamp.Reason != "STAMP_SIGNATURES_AND_CONTENT_MATCH" {
			return false
		}
	case "PARTIAL":
		if !partial || stamp.Reason != "STAMP_VERIFIED_FOR_SUPPORTED_SCOPE" {
			return false
		}
	case "NOT_PRESENT", "NOT_ASSESSED", "INVALID", "UNSUPPORTED":
		return stamp.CertificateSHA256 == "" && len(stamp.VerifiedSchemes) == 0 && !partial && stamp.TimestampEpoch == "" && len(stamp.Lineage) == 0
	default:
		return false
	}
	if !apkSignerDigest.MatchString(stamp.CertificateSHA256) || len(stamp.UnassessedSchemes) > 16 {
		return false
	}
	if _, ok := apkLineageCertificates(stamp.CertificateSHA256, stamp.Lineage); !ok {
		return false
	}
	var verified []uint32
	if r.Status == "VERIFIED" {
		verified = append(verified, 2)
	}
	if r.V3 != nil && r.V3.Status == "VERIFIED" {
		verified = append(verified, 3)
	}
	if len(verified) == 0 || !slices.Equal(verified, stamp.VerifiedSchemes) ||
		r.V31 != nil && !slices.Contains(stamp.UnassessedSchemes, 31) {
		return false
	}
	for i, scheme := range stamp.UnassessedSchemes {
		if slices.Contains(verified, scheme) || i > 0 && stamp.UnassessedSchemes[i-1] >= scheme {
			return false
		}
	}
	if stamp.TimestampEpoch != "" {
		seconds, err := strconv.ParseInt(stamp.TimestampEpoch, 10, 64)
		return err == nil && seconds > 0 && strconv.FormatInt(seconds, 10) == stamp.TimestampEpoch
	}
	return true
}

func (r APKSignatureResult) validateSigningBlocks() error {
	switch r.Status {
	case "VERIFIED":
		if r.Reason != "V2_SIGNATURES_AND_CONTENT_MATCH" || len(r.V2Signers) == 0 || len(r.V2Signers) > 10 {
			return errors.New("verified APK row lacks a bounded signer list")
		}
	case "NOT_PRESENT", "UNSUPPORTED", "INVALID":
		if len(r.V2Signers) != 0 || r.Reason == "V2_SIGNATURES_AND_CONTENT_MATCH" {
			return errors.New("unverified APK row asserted signer identity")
		}
	default:
		return errors.New("unknown APK verification outcome")
	}
	if !apkSignerReason.MatchString(r.Reason) {
		return errors.New("invalid APK verification reason")
	}
	if len(r.HigherSchemeBlocks) > 2 || len(r.HigherSchemeBlocks) == 2 &&
		(r.HigherSchemeBlocks[0] != "v3" || r.HigherSchemeBlocks[1] != "v3.1") {
		return errors.New("invalid higher scheme block inventory")
	}
	for _, scheme := range r.HigherSchemeBlocks {
		if scheme != "v3" && scheme != "v3.1" {
			return errors.New("unsupported higher scheme block")
		}
	}
	hasV3 := len(r.HigherSchemeBlocks) > 0 && r.HigherSchemeBlocks[0] == "v3"
	hasV31 := len(r.HigherSchemeBlocks) > 0 && r.HigherSchemeBlocks[len(r.HigherSchemeBlocks)-1] == "v3.1"
	if !validV2Signers(r.V2Signers) || hasV3 != (r.V3 != nil) || hasV31 != (r.V31 != nil) ||
		r.V3 != nil && !validV3Block(*r.V3, "V3", hasV31) ||
		r.V31 != nil && !validV3Block(*r.V31, "V31", false) {
		return errors.New("invalid APK signature or lineage details")
	}
	return nil
}

// ValidateSavedSigners checks the structure and cross-block coordination of a
// saved verifier result. The caller authenticates the report and APK bytes.
func (r APKSignatureResult) ValidateSavedSigners() error {
	if err := r.validateSigningBlocks(); err != nil {
		return err
	}
	if r.SourceStamp != nil && !r.validSourceStamp() {
		return errors.New("invalid saved APK source stamp result")
	}
	if r.V31 != nil {
		if r.V31Rotation != nil && *r.V31Rotation == verifyV31Rotation(r.V3, r.V31) {
			return nil
		}
	} else if r.V31Rotation == nil {
		return nil
	}
	return errors.New("inconsistent saved APK v3.1 coordination")
}

func (r APKSignatureResult) hasSignedContent() bool {
	return r.Status == "VERIFIED" || r.V3 != nil && r.V3.Status == "VERIFIED" ||
		r.V31Rotation != nil && r.V31Rotation.Status == "VERIFIED"
}

// HasAuthenticatedManifest recognizes package metadata bound to verified APK contents.
func (r APKSignatureResult) HasAuthenticatedManifest() bool {
	return r.hasSignedContent() && r.Manifest != nil && r.Manifest.Status == "READ" && validAPKManifest(*r.Manifest)
}

func validAPKManifest(manifest APKManifest) bool {
	if !apkSignerReason.MatchString(manifest.Reason) {
		return false
	}
	switch manifest.Status {
	case "READ":
		return manifest.Reason == "BINARY_MANIFEST_ROOT_READ" && apkSignerDigest.MatchString(manifest.SHA256) &&
			len(manifest.Package) <= 255 && apkManifestPackage.MatchString(manifest.Package) &&
			(manifest.Split == "" || len(manifest.Split) <= 255 && apkManifestSplit.MatchString(manifest.Split)) &&
			(manifest.VersionCode == nil || *manifest.VersionCode <= 0x7fffffff) &&
			(manifest.VersionCodeMajor == nil || *manifest.VersionCodeMajor <= 0x7fffffff) &&
			(manifest.SDK == nil || validAPKManifestSDK(*manifest.SDK))
	case "NOT_PRESENT", "UNSUPPORTED", "INVALID":
		return manifest.Reason != "BINARY_MANIFEST_ROOT_READ" && manifest.SHA256 == "" && manifest.Package == "" &&
			manifest.Split == "" && manifest.VersionCode == nil && manifest.VersionCodeMajor == nil && !manifest.VersionUnresolved && manifest.SDK == nil
	default:
		return false
	}
}

func validAPKManifestSDK(sdk APKManifestSDK) bool {
	values := map[string]*uint32{"min_sdk": sdk.MinSDK, "target_sdk": sdk.TargetSDK, "max_sdk": sdk.MaxSDK}
	for _, value := range values {
		if value != nil && (*value == 0 || *value > 0x7fffffff) {
			return false
		}
	}
	previous := ""
	for _, field := range sdk.UnresolvedFields {
		value, known := values[field]
		if !known || value != nil || field <= previous {
			return false
		}
		previous = field
	}
	empty := sdk.MinSDK == nil && sdk.TargetSDK == nil && sdk.MaxSDK == nil && len(sdk.UnresolvedFields) == 0
	switch sdk.Status {
	case "READ":
		return sdk.Reason == "USES_SDK_LITERALS_READ" && len(sdk.UnresolvedFields) == 0
	case "PARTIAL":
		return sdk.Reason == "USES_SDK_FIELDS_UNRESOLVED" && len(sdk.UnresolvedFields) > 0
	case "NOT_PRESENT":
		return sdk.Reason == "USES_SDK_NOT_PRESENT" && empty
	case "INVALID":
		return empty && (sdk.Reason == "INVALID_USES_SDK_ATTRIBUTES" || sdk.Reason == "DUPLICATE_USES_SDK" ||
			sdk.Reason == "INVALID_USES_SDK_NAMESPACE" || sdk.Reason == "SDK_RESOURCE_ID_MISMATCH")
	default:
		return false
	}
}

func validV3Block(block APKV3Block, scheme string, allowRotationSDK bool) bool {
	verified := scheme + "_SIGNATURES_AND_CONTENT_MATCH"
	if !apkSignerReason.MatchString(block.Reason) {
		return false
	}
	switch block.Status {
	case "INVALID", "UNSUPPORTED":
		return block.Reason != verified && len(block.Signers) == 0
	case "VERIFIED":
		if block.Reason != verified || len(block.Signers) == 0 || len(block.Signers) > 10 {
			return false
		}
	default:
		return false
	}
	var priorMax uint32
	var priorLineage []string
	for i, signer := range block.Signers {
		if !validV2Signers([]APKV2Signer{signer.APKV2Signer}) || signer.MinSDK == nil || signer.MaxSDK == nil ||
			*signer.MinSDK > *signer.MaxSDK || *signer.MaxSDK > 0x7fffffff || i > 0 && *signer.MinSDK != priorMax+1 ||
			signer.TargetsDevelopmentRelease && (scheme != "V31" || i > 0) {
			return false
		}
		priorMax = *signer.MaxSDK
		if earliest := signer.AdvertisedV31MinSDK; earliest != nil && (!allowRotationSDK || *earliest == 0 || *earliest > 0x7fffffff) {
			return false
		}
		lineage, valid := apkLineageCertificates(signer.CertificateSHA256, signer.Lineage)
		if !valid || len(lineage) < len(priorLineage) || !slices.Equal(lineage[:len(priorLineage)], priorLineage) {
			return false
		}
		priorLineage = lineage
	}
	return true
}

func apkLineageCertificates(certificate string, nodes []APKLineageMember) ([]string, bool) {
	if len(nodes) == 0 {
		return []string{certificate}, true
	}
	if len(nodes) > 32 || nodes[len(nodes)-1].CertificateSHA256 != certificate {
		return nil, false
	}
	seen := make(map[string]bool, len(nodes))
	digests := make([]string, 0, len(nodes))
	for _, node := range nodes {
		if !apkSignerDigest.MatchString(node.CertificateSHA256) || seen[node.CertificateSHA256] {
			return nil, false
		}
		seen[node.CertificateSHA256] = true
		digests = append(digests, node.CertificateSHA256)
	}
	return digests, true
}

// verifyV31Rotation runs after the worker's signed block data has passed
// structural validation. A valid signature on either block is insufficient to
// establish that its signer is authorized for the APK's SDK-targeted rotation.
func verifyV31Rotation(v3, v31 *APKV3Block) APKRotation {
	if v3 == nil {
		return APKRotation{"INVALID", "V31_BLOCK_WITHOUT_V3"}
	}
	if v3.Status == "INVALID" || v31.Status == "INVALID" {
		return APKRotation{"INVALID", "V3_OR_V31_BLOCK_INVALID"}
	}
	if v3.Status != "VERIFIED" || v31.Status != "VERIFIED" {
		return APKRotation{"UNSUPPORTED", "V3_OR_V31_BLOCK_UNVERIFIED"}
	}
	rotated := v31.Signers[0]
	target := *rotated.MinSDK
	earliest := uint32(33)
	if rotated.TargetsDevelopmentRelease {
		earliest--
	}
	if target < earliest {
		return APKRotation{"UNSUPPORTED", "V31_NON_RELEASE_SDK_TARGET"}
	}
	for _, signer := range v3.Signers {
		if signer.AdvertisedV31MinSDK == nil {
			return APKRotation{"UNSUPPORTED", "V31_SIGNED_TARGET_MISSING"}
		}
		if *signer.AdvertisedV31MinSDK != target {
			return APKRotation{"INVALID", "V31_SIGNED_TARGET_MISMATCH"}
		}
	}
	previous := v3.Signers[len(v3.Signers)-1]
	lastRelease := target - 1
	if rotated.TargetsDevelopmentRelease {
		lastRelease = target
	}
	if *previous.MaxSDK != lastRelease {
		return APKRotation{"INVALID", "V31_SDK_RANGE_BOUNDARY_MISMATCH"}
	}
	if len(rotated.Lineage) < 2 || len(rotated.Lineage) <= len(previous.Lineage) {
		return APKRotation{"INVALID", "V31_ROTATED_SIGNER_LACKS_PREDECESSOR"}
	}
	for i, node := range previous.Lineage {
		if node.CertificateSHA256 != rotated.Lineage[i].CertificateSHA256 {
			return APKRotation{"INVALID", "V31_LINEAGE_INCONSISTENT"}
		}
	}
	// The predecessor can be an intermediate certificate if the old block
	// does not include its own proof and the new lineage spans several rotations.
	start := max(0, len(previous.Lineage)-1)
	for _, node := range rotated.Lineage[start : len(rotated.Lineage)-1] {
		if node.CertificateSHA256 == previous.CertificateSHA256 {
			if rotated.TargetsDevelopmentRelease {
				return APKRotation{"VERIFIED", "V31_DEVELOPMENT_TARGET_AND_LINEAGE_MATCH"}
			}
			return APKRotation{"VERIFIED", "V31_SDK_TARGET_AND_LINEAGE_MATCH"}
		}
	}
	return APKRotation{"INVALID", "V31_LINEAGE_INCONSISTENT"}
}

func validV2Signers(signers []APKV2Signer) bool {
	certificates := map[string]bool{}
	for _, signer := range signers {
		if (signer.CertificateSHA1 != "" && !apkSHA1Fingerprint.MatchString(signer.CertificateSHA1)) || (signer.CertificateMD5 != "" && !apkLegacyFingerprint.MatchString(signer.CertificateMD5)) || !apkSignerDigest.MatchString(signer.CertificateSHA256) || certificates[signer.CertificateSHA256] ||
			len(signer.EmbeddedChainSHA256) > 15 || len(signer.Algorithms) == 0 || len(signer.Algorithms) > 7 {
			return false
		}
		certificates[signer.CertificateSHA256] = true
		for _, member := range signer.EmbeddedChainSHA256 {
			if !apkSignerDigest.MatchString(member) {
				return false
			}
		}
		seen := map[uint16]bool{}
		for _, algorithm := range signer.Algorithms {
			switch algorithm {
			case 0x0101, 0x0102, 0x0103, 0x0104, 0x0201, 0x0202, 0x0301, 0x0421:
				if seen[algorithm] {
					return false
				}
				seen[algorithm] = true
			default:
				return false
			}
		}
	}
	return true
}
