package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

// compareHistoricalJAR never changes the primary signers, coverage counts or
// APK verification status. Limit findings to this pass's certificate citations.
func compareHistoricalJAR(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, in iocInputs, loaded database.VerifiedIOC, prefix, provenance string, leaves []modules.IOCSigner, primary *model.Check, now time.Time) error {
	files := map[string]string{}
	for _, leaf := range leaves {
		if digest := in.signerFiles[leaf.Artifact]; digest != "" {
			files[leaf.Artifact] = digest
		} else {
			return fmt.Errorf("unbound historical certificate")
		}
	}
	check := model.Check{ID: primary.ID + "-jar23", Tool: primary.Tool, Status: "PARTIAL"}
	if err := log.Append("analysis", check.ID, "STARTED"); err != nil {
		return err
	}
	// The scope here is exactly the JAR certificates in files. Never count
	// them as successful API 26 verifications or offer them to MVT.
	out, err := modules.RunIOCWithSigners(ctx, c.Python, c.PythonSHA256, c.IOC.Script, c.IOC.SHA256, c.PythonSandbox, loaded.Package.Bundle, map[string]string{}, map[string]string{}, files, leaves, true, now)
	if err != nil {
		check.Status, check.Reason = "FAILED", "Isolated historical JAR indicator comparison failed"
		if ctx.Err() != nil {
			check.Status, check.Reason = "NOT_RUN", "Historical JAR comparison cancelled"
		}
		if e := preserveWorkerFailure(v, prefix+".jar23.failure.json", err); e != nil {
			return e
		}
	} else {
		count := 0
		for _, kind := range []string{"app:cert.md5", "app:cert.sha1", "app:cert.sha256"} {
			coverage := out.PatternCoverage[kind]
			if primary.IOC == nil || coverage.Supported != primary.IOC.Types[kind].Supported {
				return fmt.Errorf("historical certificate pattern count differs from primary")
			}
			count += coverage.Supported - coverage.Incomplete
		}
		check.Reason = fmt.Sprintf("Compared %d certificate patterns against JAR certificates from %d additional APKs verified only under API 23. %d contextual matches. API 26 verification failed. Missing v2 blocks remain unresolved.", count, len(files), len(out.CertificateMatches))
		primary.IOC.Historical = &model.HistoricalJARCoverage{APKs: len(files), Patterns: count, Matches: len(out.CertificateMatches)}
		primary.Reason += ". " + check.Reason
		check.Artifact = prefix + ".jar23.json"
		raw, e := json.Marshal(struct {
			Scope    string              `json:"scope"`
			APKs     map[string]string   `json:"apk_sha256"`
			Response modules.IOCResponse `json:"worker_response"`
		}{"API_23_JAR_CERTIFICATES_ONLY", files, out})
		if e != nil {
			return e
		}
		if e = v.Put(check.Artifact, raw); e != nil {
			return e
		}
		check.ArtifactSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
		a := indicatorAssessment(check.Tool, check.Artifact, provenance, loaded.Package.Source, false)
		a.Match, a.Classification = "CONTEXTUAL", model.UncorroboratedAnomaly
		a.ConfidenceRationale = "A historical JAR certificate matches an indicator. The APK failed API 26 verification and lacks its declared v2 block."
		a.FalsePositive = "Historical signing material can be shared and does not identify the app as installed or establish current publisher identity."
		for _, finding := range out.Findings {
			if out.CertificateMatches[finding.ID] == "" {
				continue
			}
			finding.ID = "jar23-" + finding.ID
			finding.Title = "Historical JAR certificate match requires review"
			appendAssessedFindings(r, []model.Finding{finding}, a)
		}
	}
	r.Checks = append(r.Checks, check)
	return log.Append("analysis", check.ID, check.Status)
}
