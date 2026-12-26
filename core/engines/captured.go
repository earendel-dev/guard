package engines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
)

// CapturedConfig is enrolled by the operator, never supplied by device evidence.
// A pinned hash proves identity, not publisher authenticity or rule completeness.
type CapturedConfig struct {
	Kind             string                `json:"kind"`
	ExecutableSHA256 string                `json:"executable_sha256"`
	ClamAVRuntime    string                `json:"clamav_runtime,omitempty"`
	YaraExecutable   string                `json:"yara_executable,omitempty"`
	RulesPath        string                `json:"rules_path"`
	RulesSHA256      string                `json:"rules_sha256"`
	RulesFormat      string                `json:"rules_format"`
	RulesSequence    uint64                `json:"rules_sequence,omitempty"`
	AdditionalRules  []process.NativeRules `json:"additional_rules,omitempty"`
	Publisher        string                `json:"publisher"`
	Version          string                `json:"version"`
	License          string                `json:"license"`
	Expires          time.Time             `json:"expires"`
	Python           string                `json:"python,omitempty"`
	Script           string                `json:"script,omitempty"`
	ScriptSHA256     string                `json:"script_sha256,omitempty"`
	Runtime          process.PythonRuntime `json:"runtime,omitempty"`
}

type ArtifactScan struct {
	ArchiveCoverage *ArchiveCoverage `json:"archive_coverage,omitempty"`
	APKCoverage     *APKCoverage     `json:"apk_coverage,omitempty"`
	Artifact        string           `json:"artifact"`
	SHA256          string           `json:"sha256"`
	Status          string           `json:"status"`
	Matches         []string         `json:"matches"`
	BytecodeTimeout bool             `json:"bytecode_timeout,omitempty"`
	ExpandedArchive bool             `json:"expanded_archive_scan,omitempty"`
}

type APKCoverage struct {
	ClassCount         int      `json:"class_count"`
	DEXFiles           []string `json:"dex_files"`
	UnprocessedMembers []string `json:"unprocessed_members"`
}

// CapturedResult preserves raw diagnostics separately from the user-facing check.
type CapturedResult struct {
	LongClamAV      bool                    `json:"long_clamav,omitempty"`
	CatalogCoverage *TrackerCatalogCoverage `json:"catalog_coverage,omitempty"`
	Scope           string                  `json:"scope,omitempty"`
	RuleSource      string                  `json:"rule_source,omitempty"`
	Kind            string                  `json:"kind"`
	Status          string                  `json:"status"`
	Reason          string                  `json:"reason"`
	Configuration   CapturedConfig          `json:"configuration"`
	Isolation       string                  `json:"isolation"`
	Artifacts       []ArtifactScan          `json:"artifacts"`
	Output          []string                `json:"output"`
	Errors          []string                `json:"errors"`
	Findings        []model.Finding         `json:"findings"`
}

type TrackerCatalogCoverage struct {
	Total                 int      `json:"total"`
	StaticEligible        int      `json:"static_eligible"`
	UnprocessedTrackerIDs []string `json:"unprocessed_tracker_ids"`
}

var yaraMatch = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_:]{0,255}$`)
var clamBytecodeTimeout = regexp.MustCompile(`^LibClamAV Warning: Bytecode (run timed out in interpreter after [0-9]+ opcodes|('[^\r\n]{1,256}' \(id: [0-9]+\)|[0-9]+) failed to run: Exceeded time limit)$`)

// ParseCapturedOutput rejects invented citations and accounts for every ClamAV input.
func ParseCapturedOutput(kind string, data []byte, artifacts map[string][]byte) ([]ArtifactScan, error) {
	return parseCapturedOutput(kind, data, capturedIdentities(artifacts), "")
}

func capturedIdentities(artifacts map[string][]byte) map[string]capturedIdentity {
	inputs := make(map[string]capturedIdentity, len(artifacts))
	for name, data := range artifacts {
		sha := sha256.Sum256(data)
		inputs[name] = capturedIdentity{int64(len(data)), hex.EncodeToString(sha[:])}
	}
	return inputs
}

type capturedIdentity struct {
	size int64
	sha  string
}

func parseCapturedOutput(kind string, data []byte, artifacts map[string]capturedIdentity, missingStatus string) ([]ArtifactScan, error) {
	if len(data) > 4<<20 {
		return nil, errors.New("native result exceeds parser budget")
	}
	names := make([]string, 0, len(artifacts))
	for name := range artifacts {
		names = append(names, name)
	}
	sort.Strings(names)
	rows := make([]ArtifactScan, len(names))
	index := map[string]int{}
	seen := map[string]bool{}
	matches := make(map[string]map[string]bool)
	terminal := map[string]bool{}
	lineCount := 0
	activeFile := ""
	scanStarts := make(map[string]bool)
	traceConsistent, unattributedTimeout := true, false
	fileTimeouts := make(map[string]bool)
	for i, name := range names {
		rows[i] = ArtifactScan{Artifact: name, SHA256: artifacts[name].sha, Status: "COMPLETED", Matches: []string{}}
		index[name] = i
	}
	if kind != "yara" && kind != "clamav" {
		return nil, errors.New("unknown native output format")
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lineCount++
		if lineCount > 10000 {
			return nil, errors.New("native result line budget exceeded")
		}
		var name, match string
		failed := false
		if kind == "yara" {
			parts := strings.Fields(line)
			if len(parts) != 2 || !yaraMatch.MatchString(parts[0]) || !strings.HasPrefix(parts[1], "/evidence/") {
				return nil, errors.New("invalid YARA result line")
			}
			match, name = parts[0], strings.TrimPrefix(parts[1], "/evidence/")
		} else {
			if name, start := strings.CutPrefix(line, "Scanning /evidence/"); start {
				if _, ok := index[name]; !ok || scanStarts[name] || seen[name] {
					return nil, errors.New("ClamAV scan start did not match an admitted artifact")
				}
				if activeFile != "" && !seen[activeFile] {
					traceConsistent = false
				}
				activeFile = name
				scanStarts[name] = true
				continue
			}
			if clamBytecodeTimeout.MatchString(line) {
				if activeFile == "" {
					unattributedTimeout = true
				} else {
					fileTimeouts[activeFile] = true
				}
				continue
			}
			parts := strings.SplitN(line, ": ", 2)
			if len(parts) != 2 || !strings.HasPrefix(parts[0], "/evidence/") {
				return nil, errors.New("unaccounted ClamAV diagnostic")
			}
			name = strings.TrimPrefix(parts[0], "/evidence/")
			message, fileError := strings.CutSuffix(parts[1], " ERROR")
			failed = fileError && len(message) > 0 && len(message) <= 512
			empty := parts[1] == "Empty file" && artifacts[name].size == 0
			if activeFile != name && (!failed && !empty || scanStarts[name]) {
				traceConsistent = false
			}
			if activeFile != name && (failed || empty) {
				if activeFile != "" && !seen[activeFile] {
					traceConsistent = false
				}
				activeFile = ""
			}
			if !failed && parts[1] != "OK" && !empty {
				if !strings.HasSuffix(parts[1], " FOUND") {
					return nil, errors.New("ClamAV did not complete an artifact")
				}
				match = strings.TrimSuffix(parts[1], " FOUND")
				if len(match) == 0 || len(match) > 512 {
					return nil, errors.New("invalid ClamAV signature name")
				}
			}
		}
		i, ok := index[name]
		if !ok {
			return nil, errors.New("scanner cited an uncaptured artifact")
		}
		if kind == "clamav" {
			if terminal[name] || match == "" && seen[name] {
				return nil, errors.New("contradictory or duplicate ClamAV artifact accounting")
			}
			if match == "" {
				terminal[name] = true
				activeFile = ""
			}
		}
		seen[name] = true
		if failed {
			rows[i].Status = "FAILED"
		}
		if match != "" {
			if matches[name] == nil {
				matches[name] = make(map[string]bool)
			}
			if matches[name][match] {
				continue
			}
			matches[name][match] = true
			rows[i].Matches = append(rows[i].Matches, match)
			if strings.HasPrefix(match, "Heuristics.Limits.") {
				rows[i].Status = "PARTIAL"
			}
		}
	}
	if kind == "clamav" {
		if missingStatus == "" && len(seen) != len(artifacts) {
			return nil, errors.New("ClamAV omitted an artifact")
		}
		if missingStatus != "" {
			for i := range rows {
				switch name := rows[i].Artifact; {
				case !seen[name]:
					rows[i].Status = missingStatus
				case !terminal[name]:
					// All-match callbacks can report before a file finishes.
					rows[i].Status = "PARTIAL"
				}
			}
		}
	}
	// Older output and incomplete framing cannot attribute a warning.
	batchTimeout := unattributedTimeout || !traceConsistent && len(fileTimeouts) > 0
	for i := range rows {
		if !batchTimeout && !fileTimeouts[rows[i].Artifact] {
			continue
		}
		rows[i].BytecodeTimeout = true
		if rows[i].Status == "COMPLETED" {
			rows[i].Status = "PARTIAL"
		}
	}
	return rows, nil
}

func interruptedClamAV(out process.Result) bool {
	if errors.Is(out.Err, context.DeadlineExceeded) || errors.Is(out.Err, context.Canceled) ||
		errors.Is(out.Err, process.ErrNativeScannerStalled) || out.Err == nil && out.Truncated {
		return true
	}
	var exit *exec.ExitError
	if !errors.As(out.Err, &exit) {
		return false
	}
	code := exit.ExitCode()
	// Bubblewrap reports a signalled scanner as 128 + the signal number.
	return out.Truncated || code == -1 || code > 128 && code < 193
}

func parseInterruptedClamAV(ctx context.Context, out process.Result, inputs map[string]capturedIdentity) ([]ArtifactScan, error) {
	// A killed or truncated run can leave an incomplete final line.
	completeLines := out.Output[:bytes.LastIndexByte(out.Output, '\n')+1]
	missing := "FAILED"
	if ctx.Err() != nil {
		missing = "NOT_RUN"
	}
	return parseCapturedOutput("clamav", completeLines, inputs, missing)
}

// ScanCaptured scans original captured bytes without creating plaintext case files.
func ScanCaptured(ctx context.Context, profile process.SandboxConfig, config CapturedConfig, artifacts map[string][]byte, now time.Time) CapturedResult {
	return scanCaptured(ctx, profile, config, artifacts, now, false)
}

// ScanCapturedLargeAPK uses the dedicated single-APK profile for verified bytes.
func ScanCapturedLargeAPK(ctx context.Context, profile process.SandboxConfig, config CapturedConfig, artifact string, data []byte, now time.Time) CapturedResult {
	return scanCaptured(ctx, profile, config, map[string][]byte{artifact: data}, now, true)
}

func scanCaptured(ctx context.Context, profile process.SandboxConfig, config CapturedConfig, artifacts map[string][]byte, now time.Time, largeAPK bool) CapturedResult {
	if config.Kind == "yara-x" {
		return scanYaraX(ctx, profile, config, artifacts, now, largeAPK)
	}
	r := CapturedResult{LongClamAV: config.Kind == "clamav" && process.LongClamAV(ctx), Kind: config.Kind, Status: "BLOCKED", Reason: "Incomplete or expired rules enrollment", Configuration: config, Artifacts: []ArtifactScan{}, Output: []string{}, Findings: []model.Finding{}}
	if config.Publisher == "" || config.Version == "" || config.License == "" || !config.Expires.After(now) || len(artifacts) == 0 {
		return r
	}
	r.Isolation = "LINUX_NAMESPACE_SECCOMP_RLIMIT_REQUESTED"
	r.Status = "COMPLETED"
	r.Reason = "Captured byte inputs; operator-pinned rules, publisher signature not independently verified"
	names := make([]string, 0, len(artifacts))
	for name := range artifacts {
		names = append(names, name)
	}
	sort.Strings(names)
	batches := []map[string][]byte{artifacts}
	if config.Kind == "yara" {
		batches = nil
		for _, name := range names {
			batches = append(batches, map[string][]byte{name: artifacts[name]})
		}
	}
	for index, batch := range batches {
		if config.Kind == "yara" && ctx.Err() != nil {
			for _, name := range names[index:] {
				r.Artifacts = append(r.Artifacts, unreadYaraArtifact(name, artifacts[name], "NOT_RUN"))
			}
			break
		}
		request := process.NativeRequest{Kind: config.Kind, ExecutableSHA256: config.ExecutableSHA256, ClamAVRuntime: config.ClamAVRuntime, YaraExecutable: config.YaraExecutable, RulesPath: config.RulesPath, RulesSHA256: config.RulesSHA256, RulesFormat: config.RulesFormat, AdditionalRules: config.AdditionalRules, Artifacts: batch, LargeAPK: largeAPK}
		out := process.RunNativeSandbox(ctx, profile, request)
		r.Output = append(r.Output, string(out.Output))
		var exit *exec.ExitError
		exitCode := 0
		accepted := out.Err == nil
		if config.Kind == "clamav" && errors.As(out.Err, &exit) {
			exitCode = exit.ExitCode()
			accepted = exitCode == 1 || exitCode == 2
		}
		if config.Kind == "clamav" && interruptedClamAV(out) {
			rows, err := parseInterruptedClamAV(ctx, out, capturedIdentities(batch))
			if err == nil {
				if out.Err != nil {
					r.Errors = append(r.Errors, out.Err.Error())
				}
				if out.Truncated {
					r.Errors = append(r.Errors, "ClamAV output exceeded the capture budget")
				}
				resumeClamAVBatch(ctx, &r, rows, out, batch, func(pending map[string][]byte) process.Result {
					request.Artifacts = pending
					return process.RunNativeSandbox(ctx, profile, request)
				})
				r.Artifacts = append(r.Artifacts, rows...)
				continue
			}
			r.Errors = append(r.Errors, err.Error())
		}
		if !accepted || out.Truncated || ctx.Err() != nil {
			if out.Err != nil {
				r.Errors = append(r.Errors, out.Err.Error())
			}
			r.Status, r.Reason = "FAILED", "Scanner or selected isolation failed, timed out, or exceeded output limits; inspect encrypted diagnostics"
			if config.Kind != "yara" {
				return r
			}
			r.Artifacts = append(r.Artifacts, unreadYaraArtifact(names[index], artifacts[names[index]], "FAILED"))
			continue
		}
		rows, err := ParseCapturedOutput(config.Kind, out.Output, batch)
		if err != nil {
			r.Status, r.Reason = "FAILED", err.Error()
			if config.Kind != "yara" {
				return r
			}
			r.Errors = append(r.Errors, err.Error())
			r.Artifacts = append(r.Artifacts, unreadYaraArtifact(names[index], artifacts[names[index]], "FAILED"))
			continue
		}
		if config.Kind == "clamav" && exitCode != clamAVExitCode(rows) {
			r.Status, r.Reason = "FAILED", "ClamAV exit code and per-file outcomes disagree"
			return r
		}
		r.Artifacts = append(r.Artifacts, rows...)
	}
	failed, cancelled := 0, 0
	timeoutRetry := false
	for index := range r.Artifacts {
		row := &r.Artifacts[index]
		if config.Kind == "clamav" && (row.Status == "COMPLETED" || row.Status == "PARTIAL") {
			data := artifacts[row.Artifact]
			row.ArchiveCoverage = zipCoverageForScan(data, largeAPK)
			// At most one isolated bytecode retry per captured batch. Do not turn
			// a long scan into another multi-hour pass or drop previous hits.
			retrySlow := row.BytecodeTimeout && !timeoutRetry && !process.LongClamAV(ctx)
			if process.ClamAVRetry(ctx) && len(artifacts) == 1 {
				fileLimit, scanLimit := process.ClamAVRetryProfile(int64(len(data)), largeAPK)
				row.ArchiveCoverage = zipCoverageReader(bytes.NewReader(data), int64(len(data)), fileLimit, scanLimit, largeAPK)
				row.ExpandedArchive = true
			} else if !largeAPK && ctx.Err() == nil && (needsExpandedClamAVScan(row) || retrySlow) {
				timeoutRetry = timeoutRetry || retrySlow
				retryClamAVArchive(ctx, profile, config, &r, row, data)
			}
			supplementClamAVTimeout(ctx, row, bytes.NewReader(data), int64(len(data)), largeAPK)
			if row.Status == "COMPLETED" && row.ArchiveCoverage != nil && row.ArchiveCoverage.Status == "PARTIAL" {
				row.Status = "PARTIAL"
			}
		}
		if row.Status == "FAILED" {
			failed++
		}
		if row.Status == "NOT_RUN" {
			cancelled++
		}
		if row.Status != "COMPLETED" {
			r.Status = "PARTIAL"
			r.Reason = "One or more captured inputs could not be fully scanned; inspect per-artifact accounting"
		}
		for _, match := range row.Matches {
			if strings.HasPrefix(match, "Heuristics.Limits.") {
				continue
			}
			r.Findings = append(r.Findings, model.Finding{ID: fmt.Sprintf("%s-%d", config.Kind, len(r.Findings)+1), Severity: "MEDIUM", Title: config.Kind + " rule match", Detail: fmt.Sprintf("Rule %s matched captured bytes SHA256 %s; requires analyst review and does not prove infection", match, row.SHA256), Artifact: row.Artifact})
		}
	}
	if failed+cancelled > 0 && failed+cancelled == len(r.Artifacts) {
		r.Status = "FAILED"
		r.Reason = "The scanner completed no input; inspect retained diagnostics"
		if cancelled == len(r.Artifacts) {
			r.Status, r.Reason = "NOT_RUN", "No completed input was recorded before cancellation"
		}
		return r
	}
	r.Isolation = "LINUX_NAMESPACE_SECCOMP_RLIMIT"
	return r
}

// A stalled interpreter can leave later inputs without a start or outcome.
// Try those files once under the same sandbox. Never replace an observed
// match, warning, error or started file, even when the second call succeeds.
func resumeClamAVBatch(ctx context.Context, result *CapturedResult, rows []ArtifactScan, first process.Result, inputs map[string][]byte, run func(map[string][]byte) process.Result) {
	if len(inputs) < 2 || ctx.Err() != nil || first.Truncated || !bytes.HasSuffix(first.Output, []byte("\n")) {
		return
	}
	started := make(map[string]bool)
	for _, line := range strings.Split(string(first.Output), "\n") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "Scanning /evidence/"); ok {
			started[name] = true
		}
	}
	if len(started) == 0 {
		return
	}
	pending := make(map[string][]byte)
	indices := make(map[string]int)
	for i, row := range rows {
		if row.Status == "FAILED" && !started[row.Artifact] && !row.BytecodeTimeout && len(row.Matches) == 0 {
			// An error may have no start marker. Keep every explicit outcome.
			if bytes.Contains(first.Output, []byte("/evidence/"+row.Artifact+": ")) {
				continue
			}
			pending[row.Artifact] = inputs[row.Artifact]
			indices[row.Artifact] = i
		}
	}
	if len(pending) == 0 {
		return
	}
	out := run(pending)
	result.Output = append(result.Output, string(out.Output))
	var retried []ArtifactScan
	var err error
	if interruptedClamAV(out) || ctx.Err() != nil {
		result.Errors = append(result.Errors, "ClamAV continuation interrupted")
		retried, err = parseInterruptedClamAV(ctx, out, capturedIdentities(pending))
	} else {
		code := 0
		if out.Err != nil {
			var exit *exec.ExitError
			if !errors.As(out.Err, &exit) || exit.ExitCode() != 1 && exit.ExitCode() != 2 {
				result.Errors = append(result.Errors, "ClamAV continuation: "+out.Err.Error())
				return
			}
			code = exit.ExitCode()
		}
		retried, err = ParseCapturedOutput("clamav", out.Output, pending)
		if err == nil && clamAVExitCode(retried) != code {
			err = errors.New("ClamAV continuation exit code and outcomes disagree")
		}
	}
	if err != nil {
		result.Errors = append(result.Errors, err.Error())
		return
	}
	for _, row := range retried {
		rows[indices[row.Artifact]] = row
	}
}

const clamAVMaxScanSize = "Heuristics.Limits.Exceeded.MaxScanSize"

func needsExpandedClamAVScan(row *ArtifactScan) bool {
	// Size declarations can reveal an expansion skip even if the engine
	// reported OK. Retry only the input that exceeded the ordinary budget.
	return slices.Contains(row.Matches, clamAVMaxScanSize) ||
		slices.Contains(row.Matches, "Heuristics.Limits.Exceeded.MaxFileSize") ||
		row.ArchiveCoverage != nil && row.ArchiveCoverage.ExpansionLimitExceeded
}

func retryClamAVArchive(ctx context.Context, profile process.SandboxConfig, config CapturedConfig, result *CapturedResult, row *ArtifactScan, data []byte) {
	inputs := map[string][]byte{row.Artifact: data}
	out := process.RunNativeSandbox(ctx, profile, process.NativeRequest{Kind: "clamav", ExecutableSHA256: config.ExecutableSHA256,
		ClamAVRuntime: config.ClamAVRuntime, RulesPath: config.RulesPath, RulesSHA256: config.RulesSHA256,
		RulesFormat: config.RulesFormat, AdditionalRules: config.AdditionalRules, Artifacts: inputs, ClamAVExpandArchive: true})
	applyClamAVRetry(ctx, result, row, data, out)
}

func applyClamAVRetry(ctx context.Context, result *CapturedResult, row *ArtifactScan, data []byte, out process.Result) {
	inputs := map[string][]byte{row.Artifact: data}
	result.Output = append(result.Output, string(out.Output))
	// A failed second scan must not make the first incomplete scan complete.
	// A complete match line from an interrupted retry still matters.
	if interruptedClamAV(out) || ctx.Err() != nil {
		result.Errors = append(result.Errors, "Expanded ClamAV scan interrupted; coverage remains partial")
		row.Status = "PARTIAL"
		rows, err := parseInterruptedClamAV(ctx, out, capturedIdentities(inputs))
		if err != nil {
			result.Errors = append(result.Errors, err.Error())
			return
		}
		addClamAVMatches(row, rows[0])
		row.BytecodeTimeout = row.BytecodeTimeout || rows[0].BytecodeTimeout
		return
	}
	code := 0
	if out.Err != nil {
		var exit *exec.ExitError
		if !errors.As(out.Err, &exit) || exit.ExitCode() != 1 && exit.ExitCode() != 2 {
			result.Errors = append(result.Errors, "Expanded ClamAV scan: "+out.Err.Error())
			return
		}
		code = exit.ExitCode()
	}
	if out.Truncated || ctx.Err() != nil {
		return
	}
	rows, err := ParseCapturedOutput("clamav", out.Output, inputs)
	if err != nil || code != clamAVExitCode(rows) {
		result.Errors = append(result.Errors, "Could not account for the expanded ClamAV scan")
		return
	}
	retry := rows[0]
	if retry.Status != "COMPLETED" && retry.Status != "PARTIAL" {
		return
	}
	retry.ExpandedArchive = true
	fileBytes := int64(process.ClamAVExpandedFileBytes)
	retry.ArchiveCoverage = zipCoverageReader(bytes.NewReader(data), int64(len(data)), fileBytes, process.ClamAVExpandedScanBytes, false)
	addClamAVMatches(&retry, *row)
	*row = retry
}

func addClamAVMatches(dest *ArtifactScan, source ArtifactScan) {
	for _, match := range source.Matches {
		if !strings.HasPrefix(match, "Heuristics.Limits.") && !slices.Contains(dest.Matches, match) {
			dest.Matches = append(dest.Matches, match)
		}
	}
}

// Each YARA invocation owns exactly one input, so a failed run cannot erase
// results from successful invocations elsewhere in the same batch.
func unreadYaraArtifact(name string, data []byte, status string) ArtifactScan {
	return ArtifactScan{Artifact: name, SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Status: status, Matches: []string{}}
}

func clamAVExitCode(rows []ArtifactScan) int {
	code := 0
	for _, row := range rows {
		if len(row.Matches) > 0 {
			return 1
		}
		if row.Status == "FAILED" {
			code = 2
		}
	}
	return code
}
