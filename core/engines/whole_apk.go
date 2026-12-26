package engines

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
)

// ScanWholeAPK passes one authenticated file to the native engine using a
// read-only sealed snapshot. The same pathname represents the signed receipt.
func ScanWholeAPK(ctx context.Context, profile process.SandboxConfig, c CapturedConfig, name string, snapshot *process.EvidenceArchive, now time.Time) CapturedResult {
	if c.Kind == "yara-x" {
		return scanYaraXInputs(ctx, profile, c, nil, now, true, name, snapshot)
	}
	r := CapturedResult{LongClamAV: c.Kind == "clamav" && process.LongClamAV(ctx), Kind: c.Kind, Status: "BLOCKED", Reason: "Incomplete or expired rules enrollment", Configuration: c,
		Artifacts: []ArtifactScan{}, Output: []string{}, Findings: []model.Finding{}}
	if c.Publisher == "" || c.Version == "" || c.License == "" || !c.Expires.After(now) || snapshot == nil || !snapshot.WholeAPK() {
		return r
	}
	if c.Kind == "clamav" && snapshot.Size() > process.ClamAVMaxFileBytes {
		r.Status, r.Reason = "NOT_RUN", "ClamAV does not scan individual files of 2 GiB or larger"
		return r
	}
	r.Isolation = "LINUX_NAMESPACE_SECCOMP_RLIMIT_REQUESTED"
	out := process.RunNativeSandbox(ctx, profile, process.NativeRequest{Kind: c.Kind, ExecutableSHA256: c.ExecutableSHA256,
		ClamAVRuntime: c.ClamAVRuntime, YaraExecutable: c.YaraExecutable, RulesPath: c.RulesPath, RulesSHA256: c.RulesSHA256,
		RulesFormat: c.RulesFormat, AdditionalRules: c.AdditionalRules, LargeAPK: true, APKSnapshot: snapshot, APKName: name})
	r.Output = append(r.Output, string(out.Output))
	r.Status = "FAILED"
	r.Reason = "Whole-file scanner did not return a complete result"
	inputs := map[string]capturedIdentity{name: {snapshot.Size(), snapshot.SHA256()}}
	var rows []ArtifactScan
	var err error
	interrupted := c.Kind == "clamav" && interruptedClamAV(out)
	if interrupted {
		rows, err = parseInterruptedClamAV(ctx, out, inputs)
		if out.Err != nil {
			r.Errors = append(r.Errors, out.Err.Error())
		}
		if out.Truncated {
			r.Errors = append(r.Errors, "ClamAV output exceeded the capture budget")
		}
	} else {
		if ctx.Err() != nil {
			r.Status, r.Reason = "NOT_RUN", "Whole-file scan was cancelled"
			return r
		}
		var exit *exec.ExitError
		code := 0
		if out.Err != nil {
			if c.Kind != "clamav" || !errors.As(out.Err, &exit) || exit.ExitCode() != 1 && exit.ExitCode() != 2 {
				r.Errors = append(r.Errors, out.Err.Error())
				return r
			}
			code = exit.ExitCode()
		}
		if out.Truncated {
			return r
		}
		rows, err = parseCapturedOutput(c.Kind, out.Output, inputs, "")
		if err == nil && c.Kind == "clamav" && code != clamAVExitCode(rows) {
			r.Reason = "ClamAV exit code and per-file outcome disagree"
			return r
		}
	}
	if err != nil {
		r.Errors = append(r.Errors, err.Error())
		return r
	}
	row := &rows[0]
	if interrupted && (row.Status == "FAILED" || row.Status == "NOT_RUN") {
		r.Status, r.Artifacts = row.Status, rows
		return r
	}
	if c.Kind == "clamav" {
		if ctx.Err() == nil {
			fileBytes, scanBytes, _ := process.ClamAVProfile(snapshot.Size(), true)
			if process.ClamAVRetry(ctx) {
				fileBytes, scanBytes = process.ClamAVRetryProfile(snapshot.Size(), true)
				row.ExpandedArchive = true
			}
			row.ArchiveCoverage = zipCoverageReader(snapshot, snapshot.Size(), fileBytes, scanBytes, true)
			supplementClamAVTimeout(ctx, row, snapshot, snapshot.Size(), true)
		}
		if row.Status == "COMPLETED" && (interrupted || row.ArchiveCoverage != nil && row.ArchiveCoverage.Status == "PARTIAL") {
			row.Status = "PARTIAL"
		}
	}
	r.Status, r.Artifacts, r.Isolation = row.Status, rows, "LINUX_NAMESPACE_SECCOMP_RLIMIT"
	r.Reason = "The scanner evaluated the complete authenticated input within its own coverage profile"
	if row.Status != "COMPLETED" {
		r.Reason = "Scanner limits or errors reduced coverage of the authenticated input"
	}
	if interrupted {
		r.Reason = "ClamAV was interrupted. Available matches were retained with partial coverage."
	}
	if row.BytecodeTimeout {
		r.Reason = "At least one ClamAV bytecode signature ran out of time. The other scanner results were retained."
	}
	for _, match := range row.Matches {
		if !strings.HasPrefix(match, "Heuristics.Limits.") {
			r.Findings = append(r.Findings, model.Finding{ID: fmt.Sprintf("%s-%d", c.Kind, len(r.Findings)+1), Severity: "MEDIUM",
				Title: c.Kind + " rule match", Detail: fmt.Sprintf("Rule %s matched APK bytes SHA256 %s", match, row.SHA256), Artifact: name})
		}
	}
	return r
}
