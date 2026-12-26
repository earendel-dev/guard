package investigation

import (
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

var androidQFIdentityProperties = map[string]string{
	"ro.product.manufacturer":         "manufacturer",
	"ro.product.model":                "model",
	"ro.build.version.release":        "android",
	"ro.build.version.security_patch": "security_patch",
}

func appendAndroidQFDeviceDetails(r *model.Report, v *vault.Vault, files []acquisition.ImportedFile) error {
	check := model.Check{ID: "androidqf-device-properties", Tool: "guard-import", Status: "INCONCLUSIVE",
		Reason: "The settings reported by the phone require one readable properties file."}
	for _, field := range androidQFIdentityProperties {
		delete(r.Device, field)
	}
	if len(files) == 1 && files[0].Size <= 1<<20 {
		file := files[0]
		data, err := v.ReadVerified(file.Artifact)
		if err != nil {
			return err
		}
		fields := androidQFDeviceProperties(data)
		check.Artifact, check.ArtifactSHA256 = file.Artifact, file.SHA256
		if len(fields) > 0 {
			if r.Device == nil {
				r.Device = make(map[string]string)
			}
			for field, value := range fields {
				r.Device[field] = value
			}
			check.Status = "PARTIAL"
			if len(fields) == len(androidQFIdentityProperties) {
				check.Status = "COMPLETED"
			}
			check.Reason = fmt.Sprintf("The preserved Android properties report %d of %d identity fields. The device supplied these values.", len(fields), len(androidQFIdentityProperties))
		}
	}
	r.Checks = append(r.Checks, check)
	return nil
}

func androidQFDeviceProperties(data []byte) map[string]string {
	fields := make(map[string]string)
	if !utf8.Valid(data) {
		return fields
	}
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(string(data), "\n") {
		name, value, matched := strings.Cut(strings.TrimSuffix(line, "\r"), "]: [")
		field := androidQFIdentityProperties[strings.TrimPrefix(name, "[")]
		if !matched || !strings.HasPrefix(name, "[") || field == "" {
			continue
		}
		if seen[field] {
			delete(fields, field)
			continue
		}
		seen[field] = true
		value, closed := strings.CutSuffix(value, "]")
		value = strings.TrimSpace(value)
		if !closed || value == "" || len(value) > 128 || strings.ContainsFunc(value, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
		}) {
			continue
		}
		if field == "security_patch" {
			patch, err := time.Parse(time.DateOnly, value)
			if err != nil || patch.Format(time.DateOnly) != value {
				continue
			}
		}
		fields[field] = value
	}
	return fields
}
