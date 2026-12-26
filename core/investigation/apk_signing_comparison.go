package investigation

import (
	"maps"
	"slices"

	"github.com/earendel-dev/guard/core/modules"
)

const (
	apkV2MinSDK = 24
	apkV3MinSDK = 28
	apkMaxSDK   = 0x7fffffff
)

type APKSigningRange struct {
	MinSDK     uint32             `json:"min_sdk"`
	MaxSDK     uint32             `json:"max_sdk"`
	Preview    bool               `json:"preview,omitempty"`
	Status     string             `json:"status"`
	Baseline   *APKSignerEvidence `json:"baseline,omitempty"`
	Comparison *APKSignerEvidence `json:"comparison,omitempty"`
}

type APKSignerEvidence struct {
	Scheme             string   `json:"scheme"`
	CertificatesSHA256 []string `json:"certificates_sha256"`
	LineageSHA256      []string `json:"lineage_sha256,omitempty"`
}

type apkSignerSpan struct {
	minSDK, maxSDK uint32
	evidence       APKSignerEvidence
}

type apkSigningEvidence struct {
	release []apkSignerSpan
	preview map[uint32]APKSignerEvidence
}

// A higher block with uncertain coordination leaves newer SDKs unassessed.
func verifiedAPKSigners(row modules.APKSignatureResult) apkSigningEvidence {
	var signing apkSigningEvidence
	if row.Status == "VERIFIED" {
		certificates := make([]string, 0, len(row.V2Signers))
		for _, signer := range row.V2Signers {
			certificates = append(certificates, signer.CertificateSHA256)
		}
		slices.Sort(certificates)
		end := uint32(apkMaxSDK)
		if row.V3 != nil || row.V31 != nil {
			end = apkV3MinSDK - 1
		}
		signing.release = append(signing.release, apkSignerSpan{apkV2MinSDK, end, APKSignerEvidence{Scheme: "v2", CertificatesSHA256: certificates}})
	}
	if row.V3 == nil || row.V3.Status != "VERIFIED" || row.V31 != nil && row.V31Rotation.Status != "VERIFIED" {
		return signing
	}
	signing.addV3Signers("v3", row.V3.Signers)
	if row.V31 != nil {
		signing.addV3Signers("v3.1", row.V31.Signers)
	}
	return signing
}

func (s *apkSigningEvidence) addV3Signers(scheme string, signers []modules.APKV3Signer) {
	for _, signer := range signers {
		begin := max(apkV3MinSDK, *signer.MinSDK)
		evidence := APKSignerEvidence{Scheme: scheme, CertificatesSHA256: []string{signer.CertificateSHA256}}
		if len(signer.Lineage) > 1 {
			for _, node := range signer.Lineage {
				evidence.LineageSHA256 = append(evidence.LineageSHA256, node.CertificateSHA256)
			}
		}
		if signer.TargetsDevelopmentRelease {
			s.preview = map[uint32]APKSignerEvidence{begin: evidence}
			begin++
		}
		if begin <= *signer.MaxSDK {
			s.release = append(s.release, apkSignerSpan{begin, *signer.MaxSDK, evidence})
		}
	}
}

func sameAPKSignerEvidence(a, b APKSignerEvidence) bool {
	return a.Scheme == b.Scheme && slices.Equal(a.CertificatesSHA256, b.CertificatesSHA256) && slices.Equal(a.LineageSHA256, b.LineageSHA256)
}

// Older versions omitted the ranges after an unsupported v3.1 block.
// A longer record can add coverage while preserving every verified signer.
func (a apkSigningEvidence) covers(b apkSigningEvidence) bool {
	if len(a.release) < len(b.release) || len(b.preview) > 0 && !maps.EqualFunc(a.preview, b.preview, sameAPKSignerEvidence) {
		return false
	}
	return slices.EqualFunc(a.release[:len(b.release)], b.release, func(a, b apkSignerSpan) bool {
		return a.minSDK == b.minSDK && a.maxSDK == b.maxSDK && sameAPKSignerEvidence(a.evidence, b.evidence)
	})
}

func compareAPKSigning(baseline, comparison apkSigningEvidence) []APKSigningRange {
	var ranges []APKSigningRange
	leftSpans, rightSpans := baseline.release, comparison.release
	for sdk := uint32(apkV2MinSDK); sdk <= apkMaxSDK; {
		left, leftEnd, leftRest := apkSignersAt(leftSpans, sdk)
		right, rightEnd, rightRest := apkSignersAt(rightSpans, sdk)
		end := min(leftEnd, rightEnd)
		ranges = append(ranges, APKSigningRange{MinSDK: sdk, MaxSDK: end, Status: classifyAPKSigners(left, right), Baseline: left, Comparison: right})
		sdk, leftSpans, rightSpans = end+1, leftRest, rightRest
	}
	previewSDKs := slices.AppendSeq(slices.Collect(maps.Keys(baseline.preview)), maps.Keys(comparison.preview))
	slices.Sort(previewSDKs)
	for _, sdk := range slices.Compact(previewSDKs) {
		left, right := baseline.signerForPreview(sdk), comparison.signerForPreview(sdk)
		ranges = append(ranges, APKSigningRange{MinSDK: sdk, MaxSDK: sdk, Preview: true, Status: classifyAPKSigners(left, right), Baseline: left, Comparison: right})
	}
	return ranges
}

func (s apkSigningEvidence) signerForPreview(sdk uint32) *APKSignerEvidence {
	if evidence, ok := s.preview[sdk]; ok {
		return &evidence
	}
	evidence, _, _ := apkSignersAt(s.release, sdk)
	return evidence
}

func apkSignersAt(spans []apkSignerSpan, sdk uint32) (*APKSignerEvidence, uint32, []apkSignerSpan) {
	for len(spans) > 0 && spans[0].maxSDK < sdk {
		spans = spans[1:]
	}
	switch {
	case len(spans) == 0:
		return nil, apkMaxSDK, spans
	case spans[0].minSDK > sdk:
		return nil, spans[0].minSDK - 1, spans
	default:
		return &spans[0].evidence, spans[0].maxSDK, spans
	}
}

func classifyAPKSigners(a, b *APKSignerEvidence) string {
	if a == nil || b == nil {
		return "UNVERIFIED"
	}
	sameSigners := slices.Equal(a.CertificatesSHA256, b.CertificatesSHA256)
	if len(a.CertificatesSHA256) != 1 || len(b.CertificatesSHA256) != 1 {
		if sameSigners {
			return "SAME_SIGNERS"
		}
		return "DIFFERENT_SIGNERS"
	}
	left, right := a.LineageSHA256, b.LineageSHA256
	if len(left) == 0 {
		left = a.CertificatesSHA256
	}
	if len(right) == 0 {
		right = b.CertificatesSHA256
	}
	if sameSigners {
		if sharedAPKLineageAgrees(left, right) {
			return "SAME_SIGNERS"
		}
		return "DIVERGENT_LINEAGE"
	}
	forward := slices.Index(right, left[len(left)-1])
	reverse := slices.Index(left, right[len(right)-1])
	switch {
	case forward >= 0 && reverse < 0 && sharedAPKLineageAgrees(left, right[:forward+1]):
		return "BASELINE_TO_COMPARISON"
	case reverse >= 0 && forward < 0 && sharedAPKLineageAgrees(left[:reverse+1], right):
		return "COMPARISON_TO_BASELINE"
	}
	for _, certificate := range left {
		if slices.Contains(right, certificate) {
			return "DIVERGENT_LINEAGE"
		}
	}
	return "DIFFERENT_SIGNERS"
}

// Compare the histories ending at the same certificate. A shorter proof
// can start later as long as the certificates it shares are consecutive.
func sharedAPKLineageAgrees(left, right []string) bool {
	shared := min(len(left), len(right))
	return slices.Equal(left[len(left)-shared:], right[len(right)-shared:])
}
