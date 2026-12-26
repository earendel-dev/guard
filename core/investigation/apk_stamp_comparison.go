package investigation

import (
	"slices"

	"github.com/earendel-dev/guard/core/modules"
)

type APKStampComparison struct {
	Status        string                  `json:"status"`
	SharedSchemes []uint32                `json:"shared_schemes,omitempty"`
	Baseline      *modules.APKSourceStamp `json:"baseline,omitempty"`
	Comparison    *modules.APKSourceStamp `json:"comparison,omitempty"`
}

func compareAPKStamps(a, b *modules.APKSourceStamp, sameAPK bool) *APKStampComparison {
	if a == nil && b == nil {
		return nil
	}
	result := &APKStampComparison{Status: "UNVERIFIED", Baseline: a, Comparison: b}
	if a == nil || b == nil {
		return result
	}
	left, right := hasVerifiedAPKStamp(a), hasVerifiedAPKStamp(b)
	switch {
	case a.Status == "NOT_PRESENT" && b.Status == "NOT_PRESENT":
		result.Status = "ABSENT_BOTH"
	case left && b.Status == "NOT_PRESENT":
		result.Status = "BASELINE_ONLY"
	case a.Status == "NOT_PRESENT" && right:
		result.Status = "COMPARISON_ONLY"
	case left && right:
		for _, scheme := range a.VerifiedSchemes {
			if slices.Contains(b.VerifiedSchemes, scheme) {
				result.SharedSchemes = append(result.SharedSchemes, scheme)
			}
		}
		result.Status = "NO_SHARED_SCHEME"
		if len(result.SharedSchemes) > 0 {
			result.Status = classifyAPKSigners(stampSigner(a), stampSigner(b))
		}
	}
	if sameAPK && (result.Status == "BASELINE_ONLY" || result.Status == "COMPARISON_ONLY" || left && right &&
		(a.CertificateSHA256 != b.CertificateSHA256 || len(a.Lineage) > 0 && len(b.Lineage) > 0 && !slices.Equal(a.Lineage, b.Lineage) ||
			a.TimestampEpoch != "" && b.TimestampEpoch != "" && a.TimestampEpoch != b.TimestampEpoch)) {
		result.Status = "CONFLICTING_RECORDS"
	}
	return result
}

func hasVerifiedAPKStamp(stamp *modules.APKSourceStamp) bool {
	return stamp.Status == "VERIFIED" || stamp.Status == "PARTIAL"
}

func stampSigner(stamp *modules.APKSourceStamp) *APKSignerEvidence {
	result := &APKSignerEvidence{CertificatesSHA256: []string{stamp.CertificateSHA256}}
	for _, node := range stamp.Lineage {
		result.LineageSHA256 = append(result.LineageSHA256, node.CertificateSHA256)
	}
	return result
}
