package investigation

import (
	"slices"
	"testing"

	"github.com/earendel-dev/guard/core/modules"
)

func TestAPKSignerRelationships(t *testing.T) {
	signer := func(cert string, history ...string) *APKSignerEvidence {
		return &APKSignerEvidence{CertificatesSHA256: []string{cert}, LineageSHA256: history}
	}
	coSigned := &APKSignerEvidence{CertificatesSHA256: []string{"A", "B"}}
	for _, tt := range []struct {
		name string
		a, b *APKSignerEvidence
		want string
	}{
		{"matching certificate", signer("B"), signer("B", "A", "B"), "SAME_SIGNERS"},
		{"matching co-signers", coSigned, coSigned, "SAME_SIGNERS"},
		{"unrelated certificates", signer("A"), signer("B"), "DIFFERENT_SIGNERS"},
		{"co-signer overlap", coSigned, signer("B", "A", "B"), "DIFFERENT_SIGNERS"},
		{"forward rotation", signer("A"), signer("B", "A", "B"), "BASELINE_TO_COMPARISON"},
		{"reverse rotation", signer("B", "A", "B"), signer("A"), "COMPARISON_TO_BASELINE"},
		{"overlapping histories", signer("B", "A", "B"), signer("C", "B", "C"), "BASELINE_TO_COMPARISON"},
		{"two successors", signer("B", "A", "B"), signer("C", "A", "C"), "DIVERGENT_LINEAGE"},
		{"different paths to same signer", signer("B", "A", "B"), signer("B", "C", "B"), "DIVERGENT_LINEAGE"},
		{"inconsistent predecessor", signer("B", "A", "B"), signer("C", "D", "B", "C"), "DIVERGENT_LINEAGE"},
		{"cyclic rotation claims", signer("B", "C", "B"), signer("C", "B", "C"), "DIVERGENT_LINEAGE"},
		{"missing verified signer", nil, signer("A"), "UNVERIFIED"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyAPKSigners(tt.a, tt.b); got != tt.want {
				t.Fatalf("signer relationship = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestAPKSignerSpansKeepUnassessedRanges(t *testing.T) {
	minSDK, maxSDK := uint32(30), uint32(33)
	v3 := modules.APKSignatureResult{V3: &modules.APKV3Block{Status: "VERIFIED", Signers: []modules.APKV3Signer{{
		APKV2Signer: modules.APKV2Signer{CertificateSHA256: "A"}, MinSDK: &minSDK, MaxSDK: &maxSDK,
	}}}}
	v2 := modules.APKSignatureResult{Status: "VERIFIED", V2Signers: []modules.APKV2Signer{
		{CertificateSHA256: "B"}, {CertificateSHA256: "A"},
	}}
	left := verifiedAPKSigners(v2)
	if !slices.Equal(left.release[0].evidence.CertificatesSHA256, []string{"A", "B"}) {
		t.Fatal("v2 co-signers were not canonicalized")
	}
	got := compareAPKSigning(left, verifiedAPKSigners(v3))
	if len(got) != 3 || got[0].MinSDK != 24 || got[0].MaxSDK != 29 || got[0].Status != "UNVERIFIED" ||
		got[1].MinSDK != 30 || got[1].MaxSDK != 33 || got[1].Status != "DIFFERENT_SIGNERS" ||
		got[2].MinSDK != 34 || got[2].MaxSDK != apkMaxSDK || got[2].Status != "UNVERIFIED" {
		t.Fatalf("SDK gaps were lost: %+v", got)
	}
}
