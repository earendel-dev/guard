package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
	workers "github.com/earendel-dev/guard/modules"
)

type referenceInput struct {
	Key      string `json:"key"`
	Artifact string `json:"artifact"`
	SHA256   string `json:"sha256"`
}

func canCheckReferences(ctx context.Context, c Config) bool {
	return ctx.Err() == nil && c.IOC != nil && c.PythonSandbox != nil && (workers.MatchesDigest("ioc", c.IOC.SHA256) || c.IOC.SHA256 == iocV13Digest || c.IOC.SHA256 == iocV13CRLFDigest)
}

func liveReferenceInputs(r *model.Report, hasCapture bool) []referenceInput {
	var inputs []referenceInput
	seen := map[string]bool{}
	for _, c := range r.Checks {
		key := ""
		switch {
		case hasCapture && c.ID == "apk-acquisition" && c.Artifact == "apk.inventory.json" && (c.Status == "COMPLETED" || c.Status == "PARTIAL"):
			key = "apk-inventory"
		case (c.ID == "logcat" || c.ID == "logcat-crash") && c.Artifact == c.ID+".txt" && c.Status == "COMPLETED":
			key = "guard-log-" + c.ID
		}
		if key != "" && c.ArtifactSHA256 != "" && !seen[key] {
			inputs = append(inputs, referenceInput{Key: key, Artifact: c.Artifact, SHA256: c.ArtifactSHA256})
			seen[key] = true
		}
	}
	return inputs
}

// Read the original preserved entries, never paths from device metadata.
func androidQFReferenceInputs(files []acquisition.ImportedFile) ([]referenceInput, int) {
	var inputs []referenceInput
	skipped := 0
	remaining := int64(12 << 20)
	for _, f := range files {
		var group string
		switch path.Base(f.Path) {
		case "files.json":
			group = "aqf-files"
		case "logcat.txt", "logcat_old.txt":
			group = "aqf-log"
		default:
			continue
		}
		if f.Status != "PRESERVED" || f.Size <= 0 || f.Size > remaining || len(f.Chunks) != 0 || len(inputs) >= 16 {
			skipped++
			continue
		}
		remaining -= f.Size
		inputs = append(inputs, referenceInput{Key: fmt.Sprintf("%s-%02d", group, len(inputs)), Artifact: f.Artifact, SHA256: f.SHA256})
	}
	return inputs, skipped
}

func checkAndroidQFReferences(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, files []acquisition.ImportedFile) error {
	inputs, skipped := androidQFReferenceInputs(files)
	if len(inputs) == 0 && skipped == 0 {
		return nil
	}
	loaded, release, err := loadHeldIOC(ctx, c.IOC.Database)
	if err != nil {
		r.Checks = append(r.Checks, model.Check{ID: "android-ioc-references", Tool: "guard-ioc", Status: "BLOCKED", Reason: "Signed indicator database unavailable for reference checks"})
		return log.Append("analysis", "android-ioc-references", "BLOCKED")
	}
	defer release()
	return compareAndroidReferences(ctx, c, r, v, log, loaded, inputs, skipped)
}

func compareAndroidReferences(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, loaded database.VerifiedIOC, inputs []referenceInput, skipped int) error {
	check := model.Check{ID: "android-ioc-references", Tool: "stix2-ioc/" + iocWorkerVersion, Status: "PARTIAL"}
	if !workers.MatchesDigest("ioc", c.IOC.SHA256) {
		check.Tool = "stix2-ioc/0.13.0"
	}
	finish := func(status, reason string) error {
		check.Status, check.Reason = status, reason
		r.Checks = append(r.Checks, check)
		return log.Append("analysis", check.ID, status)
	}
	if err := checkpointOfflineIntegrity(ctx); err != nil {
		return err
	}
	texts := map[string]string{}
	mapping := map[string]string{}
	var used []referenceInput
	for _, input := range inputs {
		b, err := v.ReadVerified(input.Artifact)
		if err != nil || input.SHA256 != fmt.Sprintf("%x", sha256.Sum256(b)) {
			return fmt.Errorf("reference differs from authenticated inventory")
		}
		if len(b) > 12<<20 || !utf8.Valid(b) || len(b) == 0 {
			skipped++
			continue
		}
		texts[input.Key] = string(b)
		mapping[input.Key+".txt"] = input.Artifact
		used = append(used, input)
	}
	if len(used) == 0 {
		return finish("NOT_RUN", "No supported reference inputs within size and encoding bounds")
	}
	now := time.Now().UTC()
	health, valid := assessMVTIOCSource(loaded, now)
	if !valid {
		return finish("BLOCKED", "Signed indicator database expired or failed verification")
	}
	if err := preserveIOCDatabase(v, loaded.Raw); err != nil {
		return err
	}
	if err := log.Append("analysis", check.ID, "STARTED"); err != nil {
		return err
	}
	result, err := modules.RunIOCReferences(ctx, c.Python, c.PythonSHA256, c.IOC.Script, c.IOC.SHA256, c.PythonSandbox, loaded.Package.Bundle, texts, now)
	if err != nil {
		if ctx.Err() != nil {
			return finish("NOT_RUN", "Reference check cancelled")
		}
		if e := preserveWorkerFailure(v, "android.references.failure.json", err); e != nil {
			return e
		}
		return finish("FAILED", "The isolated reference check could not process the input within its limits")
	}
	for i := range result.Findings {
		hit := &result.Findings[i]
		original := mapping[hit.Artifact]
		if original == "" {
			return fmt.Errorf("unbound reference citation")
		}
		hit.Artifact = original
		hit.ID = "ref-" + hit.ID
	}
	raw, err := json.Marshal(map[string]any{"schema": 1, "inputs": used, "skipped": skipped, "activation": loaded.Activation, "health": health, "matcher_sha256": c.IOC.SHA256, "assessed_at": now, "worker_response": result})
	if err != nil {
		return err
	}
	check.Artifact = "android.references.json"
	if err = v.Put(check.Artifact, raw); err != nil {
		return err
	}
	check.ArtifactSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	a := indicatorAssessment(check.Tool, check.Artifact, check.Artifact, loaded.Package.Source, false)
	a.Match, a.Classification = "CONTEXTUAL", model.UncorroboratedAnomaly
	a.ConfidenceRationale = "A preserved path or log contains an exact reference. It does not establish the identity, installation or activity of an application."
	a.FalsePositive = "Unrelated files and diagnostic messages can share the same name or identifier."
	appendAssessedFindings(r, result.Findings, a)
	logs := 0
	for _, input := range used {
		if strings.HasPrefix(input.Key, "aqf-log-") || strings.HasPrefix(input.Key, "guard-log-") {
			logs++
		}
	}
	check.References = &model.ReferenceCoverage{Paths: result.ReferencePaths, Logs: logs, Patterns: result.Supported, Matches: len(result.Findings), Skipped: skipped, Rejected: result.ReferenceRejected}
	return finish("PARTIAL", fmt.Sprintf("Compared %d reference patterns with %d metadata paths and %d logs. %d contextual matches, %d inputs skipped and %d rows rejected. This is not a complete filesystem, mailbox or profile inventory.", result.Supported, result.ReferencePaths, logs, len(result.Findings), skipped, result.ReferenceRejected))
}
