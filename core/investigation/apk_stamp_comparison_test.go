package investigation

import (
	"slices"
	"testing"

	"github.com/earendel-dev/guard/core/modules"
)

func TestAPKStampComparisonUsesOnlySharedVerifiedSchemes(t *testing.T) {
	a := &modules.APKSourceStamp{Status: "VERIFIED", CertificateSHA256: "A", VerifiedSchemes: []uint32{2}}
	b := &modules.APKSourceStamp{Status: "PARTIAL", CertificateSHA256: "B", VerifiedSchemes: []uint32{2, 3},
		Lineage: []modules.APKLineageMember{{CertificateSHA256: "A"}, {CertificateSHA256: "B"}}}
	other := &modules.APKSourceStamp{Status: "VERIFIED", CertificateSHA256: "A", VerifiedSchemes: []uint32{3}}
	missing := &modules.APKSourceStamp{Status: "NOT_PRESENT"}
	invalid := &modules.APKSourceStamp{Status: "INVALID"}
	for _, test := range []struct {
		name          string
		left, right   *modules.APKSourceStamp
		identical     bool
		want          string
		sharedSchemes []uint32
	}{
		{"pair has older coverage", a, nil, false, "UNVERIFIED", nil},
		{"both lack a stamp", missing, missing, false, "ABSENT_BOTH", nil},
		{"stamp on baseline only", a, missing, false, "BASELINE_ONLY", nil},
		{"stamp on comparison only", missing, a, false, "COMPARISON_ONLY", nil},
		{"affirmed stamp versus invalid stamp", a, invalid, false, "UNVERIFIED", nil},
		{"same certificate but different reviewed schemes", a, other, false, "NO_SHARED_SCHEME", nil},
		{"shared scheme with verified rotation", a, b, false, "BASELINE_TO_COMPARISON", []uint32{2}},
		{"reversed pair", b, a, false, "COMPARISON_TO_BASELINE", []uint32{2}},
		{"identical APK has conflicting verified records", a, b, true, "CONFLICTING_RECORDS", []uint32{2}},
		{"identical APK has inconsistent stamp presence", a, missing, true, "CONFLICTING_RECORDS", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := compareAPKStamps(test.left, test.right, test.identical)
			if got == nil || got.Status != test.want || !slices.Equal(got.SharedSchemes, test.sharedSchemes) ||
				got.Baseline != test.left || got.Comparison != test.right {
				t.Fatalf("unexpected stamp result: %+v", got)
			}
		})
	}
}
