// Package modules runs reviewed first-party Python analyzers in separate processes.
// Process isolation contains ordinary failures; it is not an OS security sandbox.
package modules

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"path/filepath"
	"time"
)

// Response is the complete bounded output schema for the posture module.
type Response struct {
	Schema            int                    `json:"schema"`
	Status            string                 `json:"status"`
	Device            map[string]string      `json:"device"`
	PackageCount      int                    `json:"package_count"`
	Settings          *PostureSettings       `json:"settings,omitempty"`
	Configuration     []PostureConfiguration `json:"configuration,omitempty"`
	NamespaceCoverage []PostureNamespace     `json:"namespace_coverage,omitempty"`
	Findings          []model.Finding        `json:"findings"`
	Limitations       []string               `json:"limitations"`
	Isolation         string                 `json:"isolation"`
}

// PostureConfiguration is a scoped interpretation of one captured setting.
type PostureConfiguration struct {
	ID         string   `json:"id"`
	Namespace  string   `json:"namespace"`
	Key        string   `json:"key"`
	State      string   `json:"state"`
	Detail     string   `json:"detail"`
	Value      string   `json:"value,omitempty"`
	Components []string `json:"components,omitempty"`
}

type PostureNamespace struct {
	Namespace        string `json:"namespace"`
	State            string `json:"state"`
	ParsedEntries    int    `json:"parsed_entries"`
	DuplicateKeys    int    `json:"duplicate_keys"`
	UnsupportedLines int    `json:"unsupported_lines"`
	AmbiguousKeys    int    `json:"ambiguous_keys"`
}

type PostureSettings struct {
	Accessibility PostureSetting `json:"accessibility"`
	USBDebugging  PostureSetting `json:"usb_debugging"`
}

type PostureSetting struct {
	State           string   `json:"state"`
	Components      []string `json:"components,omitempty"`
	UnparsedEntries int      `json:"unparsed_entries,omitempty"`
}

// RunPosture verifies the reviewed script and interpreter before executing fixed arguments.
func RunPosture(ctx context.Context, python, pythonHash, script, scriptHash string, artifacts map[string]string) (Response, error) {
	return RunPostureWithSandbox(ctx, python, pythonHash, script, scriptHash, artifacts, nil)
}

// RunPostureWithSandbox enforces a selected OS profile without an ordinary-process fallback.
func RunPostureWithSandbox(ctx context.Context, python, pythonHash, script, scriptHash string, artifacts map[string]string, sandbox *process.SandboxConfig) (Response, error) {
	var response Response
	for _, item := range []struct{ path, hash string }{{python, pythonHash}, {script, scriptHash}} {
		if !filepath.IsAbs(item.path) || len(item.hash) != 64 {
			return response, errors.New("module provenance missing")
		}
		actual, e := broker.Digest(item.path)
		if e != nil || actual != item.hash {
			return response, errors.New("module integrity mismatch")
		}
	}
	input, e := encodeInput(inputRequest{Schema: 1, Artifacts: artifacts}, 16<<20)
	if e != nil {
		return response, e
	}
	if len(input) > 16<<20 {
		return response, errors.New("module input too large")
	}
	var r process.Result
	isolation := "TRUSTED_PROCESS_ONLY"
	if sandbox != nil {
		r = process.RunPythonSandbox(ctx, *sandbox, python, pythonHash, script, scriptHash, input, process.PythonLimits{MemoryMiB: 256, CPUSeconds: 10, OutputBytes: 1 << 20, Timeout: 15 * time.Second})
		isolation = "LINUX_NAMESPACE_SECCOMP_RLIMIT"
	} else {
		r = process.Run(ctx, python, []string{"-I", "-S", script}, input, 1<<20, 15*time.Second)
	}
	if r.Err != nil {
		return response, workerFailure("posture", r, r.Err)
	}
	if r.Truncated {
		return response, workerFailure("posture", r, errors.New("module output limit exceeded"))
	}
	if e = json.Unmarshal(r.Output, &response); e != nil {
		return response, workerFailure("posture", r, e)
	}
	if response.Schema != 1 || response.Status != "COMPLETED" || response.Device == nil {
		return response, errors.New("invalid module response")
	}
	if err := validatePostureConfiguration(response); err != nil {
		return response, workerFailure("posture", r, err)
	}
	// The launcher, not untrusted module output, determines the isolation claim.
	response.Isolation = isolation
	return response, nil
}
