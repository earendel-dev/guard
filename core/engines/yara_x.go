package engines

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	workers "github.com/earendel-dev/guard/modules"
)

const ReviewedYaraXVersion = "1.25.0"

const priorYaraXAPKWorker = "a90bc0f5bb062fcdb2ec894a9fc9727394c8f0a37ea90412be9dcdb22ad34350"
const priorYaraXAPKWorkerCRLF = "d25bd5ac24def321700fa396f2105790db542d324a1ab40c58374521210c7e31"
const priorYaraXFileWorker = "aff6ebead470d21f4d128c9584bb3fdd62c1f599479016ae78e3d391f802368c"
const priorYaraXFileWorkerCRLF = "6bef9d9234d6b7aaae69ad41fcd868bcce5bbaf87c265f2c523fac2ee46d5fd0"
const priorYaraXVirtualWorker = "aee983ddc759dac5ffd15d5da5dd6aefbc7f27acdf280be9fd463aec816f6f40"
const priorYaraXVirtualWorkerCRLF = "b95f65bb5f166f043f2e6c8142734dffac3f24e726ab7673a078fabeb8b96999"

// The previous adapter remains valid for the original single-file bound.
func ReviewedYaraXScript(digest string) bool {
	switch digest {
	case "52035ab48c86cc1210fc0d61da1a822ae6fbc07e6f1783fddc6424546caf535b", "14708df5d0b43bb21725a4043a9a0f857b002f6dd82ee996e839130df84eaf16":
		return true
	case priorYaraXAPKWorker, priorYaraXAPKWorkerCRLF, priorYaraXFileWorker, priorYaraXFileWorkerCRLF, priorYaraXVirtualWorker, priorYaraXVirtualWorkerCRLF:
		return true
	}
	return workers.MatchesDigest("yara-x", digest)
}

func scanYaraX(ctx context.Context, profile process.SandboxConfig, c CapturedConfig, artifacts map[string][]byte, now time.Time, largeAPK bool) CapturedResult {
	return scanYaraXInputs(ctx, profile, c, artifacts, now, largeAPK, "", nil)
}

func scanYaraXInputs(ctx context.Context, profile process.SandboxConfig, c CapturedConfig, artifacts map[string][]byte, now time.Time, largeAPK bool, wholeName string, snapshot *process.EvidenceArchive) CapturedResult {
	r := CapturedResult{Kind: c.Kind, Status: "BLOCKED", Reason: "YARA-X enrollment or input bounds invalid", Configuration: c, Artifacts: []ArtifactScan{}, Output: []string{}, Errors: []string{}, Findings: []model.Finding{}}
	if c.Publisher == "" || c.License == "" || c.Version != ReviewedYaraXVersion || !c.Expires.After(now) || len(c.AdditionalRules) > 0 || (c.RulesFormat != "yar" && c.RulesFormat != "yara") || len(artifacts) == 0 && snapshot == nil || len(artifacts) > 128 {
		return r
	}
	if !ReviewedYaraXScript(c.ScriptSHA256) {
		r.Reason = "YARA-X requires the reviewed Guard adapter"
		return r
	}
	maxFile := 32 << 20
	if largeAPK {
		current := workers.MatchesDigest("yara-x", c.ScriptSHA256) ||
			c.ScriptSHA256 == priorYaraXVirtualWorker || c.ScriptSHA256 == priorYaraXVirtualWorkerCRLF
		priorFile := c.ScriptSHA256 == priorYaraXFileWorker || c.ScriptSHA256 == priorYaraXFileWorkerCRLF
		if snapshot != nil && !current && (!priorFile || snapshot.Size() > process.MaxMemoryAPKBytes) ||
			snapshot == nil && (len(artifacts) != 1 || !current && !priorFile && c.ScriptSHA256 != priorYaraXAPKWorker && c.ScriptSHA256 != priorYaraXAPKWorkerCRLF) {
			r.Reason = "Large APK scanning requires the reviewed updated YARA-X adapter and a single input"
			return r
		}
		maxFile = process.NativeLargeAPKBytes
	}
	rules, err := integrity.ReadFileBounded(c.RulesPath, 1<<20)
	if err != nil || !utf8.Valid(rules) {
		return r
	}
	sum := sha256.Sum256(rules)
	if hex.EncodeToString(sum[:]) != c.RulesSHA256 {
		return r
	}

	total := 0
	names := make([]string, 0, len(artifacts))
	hashes := map[string]string{}
	safeName := regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$`)
	if snapshot != nil {
		if !safeName.MatchString(wholeName) || !snapshot.WholeAPK() || snapshot.Size() <= process.NativeLargeAPKBytes || len(artifacts) != 0 {
			return r
		}
		hashes[wholeName] = snapshot.SHA256()
	}
	for name, data := range artifacts {
		if !safeName.MatchString(name) || len(data) > maxFile || len(data) > process.NativeBatchBytes-total || largeAPK && len(data) <= 32<<20 {
			return r
		}
		total += len(data)
		names = append(names, name)
		sum := sha256.Sum256(data)
		hashes[name] = hex.EncodeToString(sum[:])
	}
	sort.Strings(names)
	archive := snapshot
	if archive == nil {
		archive, err = process.NewEvidenceArchive(ctx, func(writer io.Writer) error {
			output := tar.NewWriter(writer)
			for _, name := range names {
				data := artifacts[name]
				if err := output.WriteHeader(&tar.Header{Name: name, Mode: 0400, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
					return err
				}
				if _, err := output.Write(data); err != nil {
					return err
				}
			}
			return output.Close()
		})
		if err != nil {
			r.Errors = append(r.Errors, err.Error())
			return r
		}
		defer archive.Close()
	}
	input, err := json.Marshal(map[string]any{"schema": 1, "rules": string(rules), "artifacts": hashes, "archive_sha256": archive.SHA256(), "large_apk": largeAPK, "whole_apk": snapshot != nil})
	if err != nil || len(input) > 24<<20 {
		return r
	}
	out := process.RunPythonEvidenceSandbox(ctx, profile, c.Python, c.ExecutableSHA256, c.Script, c.ScriptSHA256, input, process.PythonLimits{MemoryMiB: 512, CPUSeconds: 30, OutputBytes: 4 << 20, Timeout: time.Minute}, c.Runtime, archive)

	r.Output = append(r.Output, string(out.Output))
	r.Status = "FAILED"
	r.Reason = "YARA-X worker failed or returned incomplete/invalid accounting; other engines remain independent"
	if out.Err != nil {
		r.Errors = append(r.Errors, out.Err.Error())
		return r
	}
	if out.Truncated || ctx.Err() != nil {
		return r
	}
	var response struct {
		Schema    int            `json:"schema"`
		Artifacts []ArtifactScan `json:"artifacts"`
	}
	if json.Unmarshal(out.Output, &response) != nil || response.Schema != 1 || len(response.Artifacts) != len(hashes) {
		return r
	}
	seen := map[string]bool{}
	totalMatches := 0
	for _, row := range response.Artifacts {
		totalMatches += len(row.Matches)
		if totalMatches > 10000 {
			r.Reason = "YARA-X returned more matches than this result file can retain. Captured output is available in the case."
			return r
		}
		hash, ok := hashes[row.Artifact]
		if !ok || seen[row.Artifact] || row.Status != "COMPLETED" || row.SHA256 != hash {
			return r
		}
		seen[row.Artifact] = true
		matches := map[string]bool{}
		for _, match := range row.Matches {
			if !yaraMatch.MatchString(match) || matches[match] {
				return r
			}
			matches[match] = true
		}
	}
	r.Artifacts = response.Artifacts
	r.Status = "COMPLETED"
	r.Reason = "YARA-X API scanned every supplied captured byte; operator-pinned rules do not establish publisher authenticity or full-device coverage"
	r.Isolation = "LINUX_NAMESPACE_SECCOMP_RLIMIT"
	for _, row := range r.Artifacts {
		for _, match := range row.Matches {
			r.Findings = append(r.Findings, model.Finding{ID: "yara-x-" + row.Artifact + "-" + match, Severity: "MEDIUM", Title: "YARA-X rule match", Detail: "Rule " + match + " matched captured bytes SHA256 " + row.SHA256 + "; requires analyst review", Artifact: row.Artifact})
		}
	}
	return r
}
