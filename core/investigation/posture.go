package investigation

import (
	"context"
	"encoding/json"
	"runtime"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
	workers "github.com/earendel-dev/guard/modules"
)

func (s *Service) analyzePosture(ctx context.Context, r *model.Report, v *vault.Vault, artifacts, hashes map[string]string) (*modules.PostureSettings, error) {
	c := s.config
	check := model.Check{ID: "android-posture", Status: "NOT_RUN", Tool: "android-posture/0.1"}
	isolation := model.Check{ID: "python-isolation", Status: "NOT_RUN", Reason: "No Android posture analyzer was started", Tool: "guard-runtime/0.2"}
	offline := offlineScope(ctx) != nil
	digest, digestError := workers.Digest("posture")
	bundled := digestError == nil && digest == c.PostureSHA256
	var settings *modules.PostureSettings
	if bundled {
		check.Tool = "android-posture/0.3.0"
	}
	switch {
	case c.PostureScript == "" && c.PostureSHA256 == "":
		check.Reason = "Android posture analyzer is not enrolled"
	case ctx.Err() != nil:
		check.Reason = "Session cancelled"
	case offline && len(artifacts) == 0:
		check.Status, check.Reason = "NOT_AVAILABLE", "No complete authenticated historical Android read was available"
	case offline && (c.PythonSandbox == nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64"):
		check.Status, check.Reason = "BLOCKED", "Saved Android posture analysis requires the Linux OS sandbox"
	case offline && (c.Python == "" || c.PythonSHA256 == "" || c.PostureScript == "" || c.PostureSHA256 == ""):
		check.Status, check.Reason = "BLOCKED", "Saved Android posture analysis requires a reviewed interpreter and analyzer pin"
	default:
		if offline {
			pins := map[string]string{
				c.Python: c.PythonSHA256, c.PostureScript: c.PostureSHA256,
				"/usr/bin/bwrap": c.PythonSandbox.BubblewrapSHA256, "/usr/bin/prlimit": c.PythonSandbox.PrlimitSHA256,
			}
			if err := trackOfflinePins(ctx, pins); err != nil {
				return nil, err
			}
		}
		result, err := modules.RunPostureWithSandbox(ctx, c.Python, c.PythonSHA256, c.PostureScript, c.PostureSHA256, artifacts, c.PythonSandbox)
		if err != nil {
			if failureError := preserveWorkerFailure(v, "posture.failure.json", err); failureError != nil {
				return nil, failureError
			}
			check.Status, check.Reason = "FAILED", "Trusted analyzer unavailable or rejected"
			isolation.Status, isolation.Reason = "FAILED", "Analyzer or selected sandbox failed. No fallback was used."
		} else {
			check.Status, check.Reason = "COMPLETED", "Supported device metadata interpreted. Separate checks record unavailable or ambiguous settings. This describes reported configuration."
			check.Artifact = "posture.json"
			data, err := json.Marshal(result)
			if err != nil {
				return nil, err
			}
			if err = v.Put(check.Artifact, data); err != nil {
				return nil, err
			}
			if r.Device == nil {
				r.Device = make(map[string]string)
			}
			for key, value := range result.Device {
				if !offline || value != "UNKNOWN" || r.Device[key] == "" {
					r.Device[key] = value
				}
			}
			r.Limitations = append(r.Limitations, result.Limitations...)
			if result.Settings != nil && bundled {
				settings = result.Settings
				r.Checks = append(r.Checks, postureSettingsChecks(*settings, hashes, check.Tool)...)
			}
			if bundled {
				r.Checks = append(r.Checks, postureConfigurationChecks(result, hashes, check.Tool)...)
			}
			if bundled {
				result.Findings = append(result.Findings, overlappingRoles(result, hashes)...)
			}
			appendAssessedFindings(r, result.Findings, model.FindingAssessment{
				Classification:      model.UncorroboratedAnomaly,
				Match:               "CONTEXTUAL",
				Tool:                check.Tool,
				AnalysisArtifact:    check.Artifact,
				ConfidenceRationale: "Device-reported configuration triggered a posture check. Independent corroboration is unavailable.",
				FalsePositive:       "Legitimate device configuration, an older build or invalid device-supplied metadata can trigger the same observation.",
			})
			isolation.Status, isolation.Reason = "NOT_AVAILABLE", "Trusted first-party process only. The OS sandbox was not selected."
			if result.Isolation == "LINUX_NAMESPACE_SECCOMP_RLIMIT" {
				isolation.Status, isolation.Reason = "COMPLETED", "Linux filesystem, PID and network namespaces, seccomp spawn denial, CPU, memory and file limits, and 8 MiB of private scratch"
			}
		}
	}
	r.Checks = append(r.Checks, isolation, check)
	return settings, nil
}
