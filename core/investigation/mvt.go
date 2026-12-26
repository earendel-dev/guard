package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/updates"
	"github.com/earendel-dev/guard/core/vault"
	workers "github.com/earendel-dev/guard/modules"
)

const mvtExpiredIOCReason = "The signed indicator snapshot expired. MVT was not started."

func (s *Service) analyzeMVT(ctx context.Context, r *model.Report, v *vault.Vault, log *audit.Log, artifacts map[string]string, loaded database.VerifiedIOC, preflightError error, files []modules.MVTAPKFile) error {
	if err := checkpointOfflineIntegrity(ctx); err != nil {
		return err
	}
	check := model.Check{ID: "mvt", Status: "NOT_AVAILABLE", Reason: "No optional reviewed MVT runtime enrolled", Tool: "mvt"}
	if config := s.config.MVT; config != nil {
		check.Status, check.Reason = "BLOCKED", "MVT requires verified nonexpired IOC provenance and the Linux OS sandbox"
		now := time.Now().UTC()
		health, valid := assessMVTIOCSource(loaded, now)
		valid = valid && s.config.IOC != nil && preflightError == nil
		if errors.Is(preflightError, updates.ErrExpired) {
			check.Reason, check.ReasonCode = mvtExpiredIOCReason, "EXPIRED"
		}
		if ctx.Err() != nil {
			check.Status, check.Reason = "NOT_RUN", "Session cancelled"
			check.ReasonCode = ""
		} else if valid && s.config.PythonSandbox != nil {
			mvtArtifacts, packageSource, err := mvtMetadataInputs(r, v, artifacts)
			if err != nil {
				return err
			}
			var ambiguous, missing, incomplete int
			selection := mvtSDKSelection{SDK: capturedReleaseSDK(r, mvtArtifacts["properties"])}
			if len(files) > 0 && workers.MatchesDigest("mvt", config.SHA256) {
				hashes := map[string]string{}
				for _, file := range files {
					hashes[file.Artifact] = file.SHA256
				}
				signers, _, err := readSignerInventory(r, v, iocInputs{fileHashes: hashes}, nil, &selection)
				if err != nil {
					return err
				}
				ambiguous, missing, incomplete = bindMVTCertificates(files, signers)
			}
			s.progressTo("ANALYSIS_MVT")
			if err := log.Append("analysis", "mvt", "STARTED"); err != nil {
				return err
			}
			result, err := modules.RunMVTWithAPKs(ctx, s.config.Python, s.config.PythonSHA256, *config, s.config.PythonSandbox, loaded.Package.Bundle, mvtArtifacts, files)
			if err != nil {
				check.Status, check.Reason = "FAILED", "MVT adapter or selected isolation failed; diagnostics preserved, no fallback"
				if e := preserveWorkerFailure(v, "mvt.failure.json", err); e != nil {
					return e
				}
			} else {
				if packageSource != "packages.txt" {
					result.Inputs["packages.json"] = packageSource
					for i := range result.Findings {
						if result.Findings[i].Artifact == "packages.txt" {
							result.Findings[i].Artifact = packageSource
						}
					}
				}
				check.Status = "PARTIAL"
				check.Reason = fmt.Sprintf("MVT %s processed %d captured metadata inputs and %d preserved APK digest records. It retained %d unsupported package lines and %d unsupported settings continuation rows in the originals. AndroidQF acquisition coverage remains incomplete.", result.Version, len(result.Inputs), len(files), result.UnsupportedPackageLines, result.UnsupportedSettingLines)
				if result.JoinedBootHistories > 0 {
					check.Reason += fmt.Sprintf(" Joined %d complete boot histories for MVT. Originals retained.", result.JoinedBootHistories)
				}
				if result.JoinedSecureProfiles > 0 {
					check.Reason += fmt.Sprintf(" Joined %d complete multiline Wi-Fi profiles as single settings using escaped line breaks. Originals retained.", result.JoinedSecureProfiles)
				}
				if selection.Selected > 0 {
					check.Reason += fmt.Sprintf(" For %d APKs with multiple verified certificates, only one applied to reported release API %d. The reported SDK is not independently attested.", selection.Selected, selection.SDK)
				}
				if coverage := result.PackageCoverage; coverage != nil {
					if len(files) > 0 {
						check.Reason += fmt.Sprintf(" Supplied one verified signing certificate for %d of %d APKs. Excluded APKs with unresolved multiple signing certificates: %d, no verified signer: %d, incomplete fingerprints: %d.", coverage.VerifiedCertificates, len(files), ambiguous, missing, incomplete)
					}
					check.Reason += fmt.Sprintf(" Android reported installers for %d of %d adapted packages. %d package rows had invalid or ambiguous installer fields.", coverage.ReportedInstallers, coverage.Packages, coverage.InvalidInstallerRows)
				}
				check.Artifact = "mvt.analysis.json"
				provenance, e := json.Marshal(map[string]any{"configuration": config, "python_sha256": s.config.PythonSHA256, "signer_selection": selection, "ioc_activation": loaded.Activation, "ioc_health": health, "ioc_review": loaded.Package.ReviewProvenance, "isolation": result.Isolation, "assessed_at": now, "scope": "Captured package names, properties, settings/processes and eligible preserved APK digest metadata; AndroidQF acquisition remains incomplete"})
				if e != nil {
					return e
				}
				if e = v.Put("mvt.provenance.json", provenance); e != nil {
					return e
				}
				freshness := mvtIOCFreshnessCheck(health, provenance, loaded.Package.Source.Updated)
				describeCatalog(&freshness, loaded.Package.ReviewProvenance)
				describeCatalogMatch(&freshness, s.config.ConfigPath, loaded, now)
				r.Checks = append(r.Checks, freshness)
				links := maps.Clone(result.Inputs)
				if coverage := result.PackageCoverage; coverage != nil && coverage.VerifiedCertificates > 0 {
					links["guard/verified_certificates"] = apkSignatureArtifact
				}
				manifest, e := json.Marshal(links)
				if e != nil {
					return e
				}
				if e = v.Put("mvt.input-manifest.json", manifest); e != nil {
					return e
				}
				data, e := json.Marshal(result)
				if e != nil {
					return e
				}
				if e = v.Put(check.Artifact, data); e != nil {
					return e
				}
				appendAssessedFindings(r, result.Findings, indicatorAssessment("MVT "+result.Version, check.Artifact, "mvt.provenance.json", loaded.Package.Source, false))
				r.Limitations = append(r.Limitations, result.Limitations...)
			}
		}
	}
	r.Checks = append(r.Checks, check)
	return log.Append("analysis", "mvt", check.Status)
}

func mvtFallbackSource(r *model.Report) (*model.Check, error) {
	var fallback *model.Check
	for _, check := range r.Checks {
		if check.ID != apkFallbackCheckID || check.Status != "COMPLETED" {
			continue
		}
		if fallback != nil || check.Artifact != apkFallbackArtifact || len(check.ArtifactSHA256) != 64 {
			return nil, errors.New("invalid or ambiguous alternative package inventory provenance")
		}
		fallback = &check
	}
	return fallback, nil
}

func mvtMetadataInputs(r *model.Report, v *vault.Vault, captured map[string]string) (map[string]string, string, error) {
	fallback, err := mvtFallbackSource(r)
	if err != nil || fallback == nil {
		return captured, "packages.txt", err
	}
	data, err := v.ReadVerified(fallback.Artifact)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != fallback.ArtifactSHA256 {
		return nil, "", errors.Join(err, errors.New("alternative package inventory did not match its acquisition check"))
	}
	inputs := maps.Clone(captured)
	inputs["packages"] = string(data)
	return inputs, fallback.Artifact, nil
}

func assessMVTIOCSource(loaded database.VerifiedIOC, now time.Time) (string, bool) {
	health := database.Health(loaded.Package.Source, loaded.Package.Bundle, now)
	var metadata updates.Metadata
	if json.Unmarshal(loaded.Activation.Metadata, &metadata) != nil || !metadata.Expires.After(now) {
		return health, false
	}
	return health, health == "CURRENT" || health == "AGING" || health == "STALE"
}

func mvtIOCFreshnessCheck(health string, provenance []byte, updated time.Time) model.Check {
	check := model.Check{ID: "mvt-ioc-freshness", Status: "PARTIAL", ReasonCode: health, Tool: "guard-ioc", IndicatorDate: updated.UTC().Format(time.DateOnly),
		Artifact: "mvt.provenance.json", ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(provenance))}
	switch health {
	case "CURRENT":
		check.Status = "COMPLETED"
		check.Reason = "The signed indicator snapshot is within its configured freshness window."
	case "AGING":
		check.Reason = "The signed indicator snapshot is aging. Indicators published after the snapshot may be absent."
	case "STALE":
		check.Reason = "The signed indicator snapshot is stale. The configured policy allows this snapshot until expiration and newer indicators may be absent."
	}
	return check
}

// AQFPackages has one certificate slot per file. Do not choose between
// distinct verified leaves or duplicate a file to simulate more slots.
func bindMVTCertificates(files []modules.MVTAPKFile, signers []modules.IOCSigner) (ambiguous, missing, incomplete int) {
	byFile := map[string]map[modules.IOCSigner]struct{}{}
	for _, s := range signers {
		if byFile[s.Artifact] == nil {
			byFile[s.Artifact] = make(map[modules.IOCSigner]struct{})
		}
		byFile[s.Artifact][s] = struct{}{}
	}
	for i, file := range files {
		files[i].Certificate = nil
		candidates := byFile[file.Artifact]
		if len(candidates) == 0 {
			missing++
			continue
		}
		if len(candidates) > 1 {
			ambiguous++
			continue
		}
		for s := range candidates {
			if s.MD5 == "" || s.SHA1 == "" || s.SHA256 == "" {
				incomplete++
				continue
			}
			files[i].Certificate = &modules.MVTCertificate{MD5: s.MD5, SHA1: s.SHA1, SHA256: s.SHA256}
		}
	}
	return
}
