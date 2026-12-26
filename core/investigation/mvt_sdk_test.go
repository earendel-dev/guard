package investigation

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
)

func TestMVTReleasePropertyBinding(t *testing.T) {
	const good = "[ro.build.version.sdk]: [26]\r\n[ro.build.version.codename]: [REL]\n[ro.build.version.preview_sdk]: [0]\n"
	for _, raw := range []string{good, good + good, strings.Replace(good, "REL", "preview", 1), strings.Replace(good, "[0]", "[1]", 1), strings.Replace(good, "26", "026", 1), strings.Replace(good, "26", "23", 1), good + "[ro.build.version.sdk]: invalid\n", ""} {
		c := model.Check{ID: "properties", Status: "COMPLETED", Artifact: "properties.txt", ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))}
		report := &model.Report{Checks: []model.Check{c}}
		if v := capturedReleaseSDK(report, raw); (v == 26) != (raw == good) {
			t.Fatal(v, raw)
		}
		if capturedReleaseSDK(report, raw+"\n") != 0 {
			t.Fatal("digest mismatch")
		}
		report.Checks = append(report.Checks, c)
		if capturedReleaseSDK(report, raw) != 0 {
			t.Fatal("ambiguous properties")
		}
		report.Checks = report.Checks[:1]
		report.Checks[0].Status = "PARTIAL"
		if capturedReleaseSDK(report, raw) != 0 {
			t.Fatal("partial properties")
		}
	}
}
func TestMVTScopedLeaf(t *testing.T) {
	start, end := uint32(28), uint32(35)
	old := modules.APKV2Signer{CertificateSHA256: "first", CertificateSHA1: "sha", CertificateMD5: "md"}
	rotated := old
	rotated.CertificateSHA256 = "next"
	row := modules.APKSignatureResult{Status: "VERIFIED", V2Signers: []modules.APKV2Signer{old}, V3: &modules.APKV3Block{Status: "VERIFIED", Signers: []modules.APKV3Signer{{APKV2Signer: rotated, MinSDK: &start, MaxSDK: &end}}}}
	all := verifiedSignerLeaves(row)
	for api, want := range map[uint32]string{0: "", 23: "", 24: "first", 27: "first", 28: "next", 35: "next", 36: ""} {
		s := mvtSDKSelection{SDK: api}
		got := s.selectLeaf(row, all)
		if want == "" && (len(got) != 2 || s.Selected != 0) || want != "" && (len(got) != 1 || got[0].SHA256 != want || s.Selected != 1) {
			t.Fatal(api, got)
		}
	}
	s := mvtSDKSelection{SDK: 26}
	row.V2Signers = append(row.V2Signers, rotated)
	if len(s.selectLeaf(row, all)) != 2 {
		t.Fatal("chose between co-signers")
	}
	row.V2Signers = row.V2Signers[:1]
	row.V3.Status = "FAILED"
	if len(s.selectLeaf(row, all)) != 2 {
		t.Fatal("failed block")
	}
	row.V3.Status = "VERIFIED"
	row.V31 = &modules.APKV3Block{Status: "VERIFIED"}
	if len(s.selectLeaf(row, all)) != 2 {
		t.Fatal("unverified coordination")
	}
}
