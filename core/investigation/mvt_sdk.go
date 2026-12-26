package investigation

import (
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
)

// Device properties identify a comparison target only. They cannot authenticate
// a signer or establish which APK was installed. Require a complete, digest-bound
// capture and reject duplicate keys, malformed values and preview builds.
func capturedReleaseSDK(r *model.Report, raw string) uint32 {
	if raw == "" {
		return 0
	}
	seen := false
	for _, c := range r.Checks {
		if c.ID != "properties" {
			continue
		}
		if seen || c.Status != "COMPLETED" || c.Artifact != "properties.txt" || c.ArtifactSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(raw))) {
			return 0
		}
		seen = true
	}
	if !seen {
		return 0
	}
	values := map[string]string{}
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		for _, key := range []string{"sdk", "codename", "preview_sdk"} {
			prefix := "[ro.build.version." + key + "]"
			if !strings.HasPrefix(line, prefix) {
				continue
			}
			_, dup := values[key]
			value, ok := strings.CutPrefix(line, prefix+": [")
			if dup || !ok || !strings.HasSuffix(value, "]") {
				return 0
			}
			values[key] = strings.TrimSuffix(value, "]")
		}
	}
	sdk, err := strconv.ParseUint(values["sdk"], 10, 32)
	if err != nil || strconv.FormatUint(sdk, 10) != values["sdk"] || sdk < apkV2MinSDK || sdk > apkMaxSDK || values["codename"] != "REL" || values["preview_sdk"] != "0" {
		return 0
	}
	return uint32(sdk)
}

type mvtSDKSelection struct {
	SDK      uint32 `json:"reported_release_api,omitempty"`
	Selected int    `json:"resolved_apks"`
}

// Only called after validating the signed inventory and binding each APK digest.
// Preserve all leaves for the independent IOC pass. Never pick a co-signer.
func (s *mvtSDKSelection) selectLeaf(row modules.APKSignatureResult, all []modules.IOCSigner) []modules.IOCSigner {
	if s.SDK < apkV2MinSDK || row.Status != "VERIFIED" || row.V3 == nil || row.V3.Status != "VERIFIED" ||
		(row.V31 != nil && (row.V31.Status != "VERIFIED" || row.V31Rotation == nil || row.V31Rotation.Status != "VERIFIED")) {
		return all
	}
	var digest string
	for _, span := range verifiedAPKSigners(row).release {
		if span.minSDK > s.SDK || span.maxSDK < s.SDK {
			continue
		}
		if digest != "" || len(span.evidence.CertificatesSHA256) != 1 {
			return all
		}
		digest = span.evidence.CertificatesSHA256[0]
	}
	for _, leaf := range all {
		if digest != "" && digest == leaf.SHA256 && leaf.SHA1 != "" && leaf.MD5 != "" {
			s.Selected++
			return []modules.IOCSigner{leaf}
		}
	}
	return all
}
