package modules

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV31RotationRequiresSDKContinuityAndAuthorizedSuccessor(t *testing.T) {
	const predecessor = "predecessor"
	target, boundary := uint32(34), uint32(33)
	for _, tt := range []struct {
		name    string
		maxSDK  uint32
		lineage []APKLineageMember
		want    APKRotation
	}{
		{"authorized successor", boundary, []APKLineageMember{{CertificateSHA256: predecessor}, {CertificateSHA256: "successor"}}, APKRotation{"VERIFIED", "V31_SDK_TARGET_AND_LINEAGE_MATCH"}},
		{"uncovered SDK", boundary - 1, []APKLineageMember{{CertificateSHA256: predecessor}, {CertificateSHA256: "successor"}}, APKRotation{"INVALID", "V31_SDK_RANGE_BOUNDARY_MISMATCH"}},
		{"missing proof", boundary, nil, APKRotation{"INVALID", "V31_ROTATED_SIGNER_LACKS_PREDECESSOR"}},
		{"unrelated verified proof", boundary, []APKLineageMember{{CertificateSHA256: "other"}, {CertificateSHA256: "successor"}}, APKRotation{"INVALID", "V31_LINEAGE_INCONSISTENT"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v3 := &APKV3Block{Status: "VERIFIED", Signers: []APKV3Signer{
				{APKV2Signer: APKV2Signer{CertificateSHA256: predecessor}, MaxSDK: &tt.maxSDK, AdvertisedV31MinSDK: &target},
			}}
			v31 := &APKV3Block{Status: "VERIFIED", Signers: []APKV3Signer{{MinSDK: &target, Lineage: tt.lineage}}}
			if got := verifyV31Rotation(v3, v31); got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestAPKSourceStampRequiresVerifiedSchemeAndCompleteStampFields(t *testing.T) {
	digest := strings.Repeat("a", 64)
	stamp := APKSourceStamp{Status: "VERIFIED", Reason: "STAMP_SIGNATURES_AND_CONTENT_MATCH",
		CertificateSHA256: digest, VerifiedSchemes: []uint32{2}}
	for _, tc := range []struct {
		name     string
		mutate   func(*APKSignatureResult)
		required bool
		want     bool
	}{
		{"verified stamp", func(*APKSignatureResult) {}, true, true},
		{"historical worker", func(r *APKSignatureResult) { r.SourceStamp = nil }, false, true},
		{"new worker omitted stamp result", func(r *APKSignatureResult) { r.SourceStamp = nil }, true, false},
		{"unverified APK scheme claimed", func(r *APKSignatureResult) { r.SourceStamp.VerifiedSchemes = []uint32{3} }, true, false},
		{"false successful scope", func(r *APKSignatureResult) { r.SourceStamp.UnassessedSchemes = []uint32{1} }, true, false},
		{"lineage terminates at a different key", func(r *APKSignatureResult) {
			r.SourceStamp.Lineage = []APKLineageMember{{CertificateSHA256: strings.Repeat("b", 64)}}
		}, true, false},
		{"duplicate certificate in stamp lineage", func(r *APKSignatureResult) {
			r.SourceStamp.Lineage = []APKLineageMember{{CertificateSHA256: digest}, {CertificateSHA256: digest}}
		}, true, false},
		{"noncanonical timestamp", func(r *APKSignatureResult) { r.SourceStamp.TimestampEpoch = "+1" }, true, false},
		{"unverified certificate claim", func(r *APKSignatureResult) { r.SourceStamp.Status = "UNSUPPORTED" }, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := stamp
			row := APKSignatureResult{Artifact: "test.apk", SHA256: digest, Status: "VERIFIED", Reason: "V2_SIGNATURES_AND_CONTENT_MATCH",
				V2Signers:   []APKV2Signer{{CertificateSHA256: digest, Algorithms: []uint16{0x103}}},
				Manifest:    &APKManifest{Status: "NOT_PRESENT", Reason: "MANIFEST_ENTRY_MISSING"},
				SourceStamp: &copy}
			tc.mutate(&row)
			data, err := json.Marshal(apkSignatureResponse{Schema: 1, Profile: APKSignatureProfile,
				Cryptography: APKSignatureCryptography511, Artifacts: []APKSignatureResult{row}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = decodeAPKSignatures(data, map[string]string{"test.apk": digest}, APKSignatureCryptography511, tc.required, false); (err == nil) != tc.want {
				t.Fatalf("stamp decoding error = %v, expected acceptance %v", err, tc.want)
			}
		})
	}
}

func TestAPKManifestSDKRequiresAuthenticatedLiteralCoverage(t *testing.T) {
	digest := strings.Repeat("a", 64)
	minimum, zero := uint32(23), uint32(0)
	for _, tc := range []struct {
		name     string
		sdk      *APKManifestSDK
		required bool
		verified bool
		want     bool
	}{
		{"historical manifest", nil, false, true, true},
		{"omitted by current worker", nil, true, true, false},
		{"no signed contents", nil, true, false, true},
		{"unauthenticated APK claims absence", &APKManifestSDK{Status: "NOT_PRESENT", Reason: "USES_SDK_NOT_PRESENT"}, true, false, false},
		{"element absent", &APKManifestSDK{Status: "NOT_PRESENT", Reason: "USES_SDK_NOT_PRESENT"}, true, true, true},
		{"partial literals", &APKManifestSDK{Status: "PARTIAL", Reason: "USES_SDK_FIELDS_UNRESOLVED", MinSDK: &minimum, UnresolvedFields: []string{"target_sdk"}}, true, true, true},
		{"zero literal", &APKManifestSDK{Status: "READ", Reason: "USES_SDK_LITERALS_READ", MinSDK: &zero}, true, true, false},
		{"duplicate unresolved field", &APKManifestSDK{Status: "PARTIAL", Reason: "USES_SDK_FIELDS_UNRESOLVED", UnresolvedFields: []string{"target_sdk", "target_sdk"}}, true, true, false},
		{"field both literal and unresolved", &APKManifestSDK{Status: "PARTIAL", Reason: "USES_SDK_FIELDS_UNRESOLVED", MinSDK: &minimum, UnresolvedFields: []string{"min_sdk"}}, true, true, false},
		{"absent element with literal", &APKManifestSDK{Status: "NOT_PRESENT", Reason: "USES_SDK_NOT_PRESENT", MinSDK: &minimum}, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := APKSignatureResult{Artifact: "test.apk", SHA256: digest, Status: "INVALID", Reason: "MISSING_OR_AMBIGUOUS_ZIP_END"}
			if tc.verified {
				row.Status, row.Reason = "VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH"
				row.V2Signers = []APKV2Signer{{CertificateSHA256: digest, Algorithms: []uint16{0x103}}}
			}
			if tc.verified || tc.sdk != nil {
				row.Manifest = &APKManifest{Status: "READ", Reason: "BINARY_MANIFEST_ROOT_READ", SHA256: digest,
					Package: "org.example", SDK: tc.sdk}
			}
			data, err := json.Marshal(apkSignatureResponse{Schema: 1, Profile: APKSignatureProfile,
				Cryptography: APKSignatureCryptography511, Artifacts: []APKSignatureResult{row}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = decodeAPKSignatures(data, map[string]string{"test.apk": digest}, APKSignatureCryptography511, false, tc.required); (err == nil) != tc.want {
				t.Fatalf("manifest decoding error = %v, expected acceptance %v", err, tc.want)
			}
		})
	}
}
