package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/policy"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/updates"
	"github.com/earendel-dev/guard/core/vault"
	workers "github.com/earendel-dev/guard/modules"
	"path/filepath"
	"strings"
	"time"
)

// IOCConfig enrolls one database and a pinned first-party worker outside the UI.
type IOCConfig struct {
	Database database.RegistryEntry `json:"database"`
	Script   string                 `json:"script"`
	SHA256   string                 `json:"sha256"`
}

const (
	iocWorkerVersion = "0.14.0"
	iocV13Digest     = "3ec48cc28ae496660edb90e5927581bf6d620a76d572c0f262260b70f0f20fb2"
	iocV13CRLFDigest = "42f3db15d88ce48cb5dc3f50e90f9007ffda83a322caf5f5b0d11a73aa029443"
	iocV12Digest     = "ae611741b10acb62498cfa7da3dac745114a5d215fa13a770d355dd2d8152a2e"
	iocV12CRLFDigest = "9f27bba198590a1e54033cc8dfde0d94bb9436b21b8ad3ce455db92ce865e14e"
	iocV11Digest     = "6c4b547ba5bbec34a9096ab91bff52634eb13f60f4eb57e705cbd9b690f350e7"
	iocV11CRLFDigest = "cda43098b4fbf068a5802a5212b66d18052bb5b38b348c5e57aef20e0f82ff7c"
	iocV10Digest     = "73c444e6c646beae34ed82223f78e98b450caa14ff887eff19397355353f7d64"
	iocV10CRLFDigest = "e24275dfa6094e7e7a0551a39cb25b64d01503477c073d4ae68e65f1a5dfb2f4"
	iocV09Digest     = "6858a25c998ed36d1e93f1f5dc3f6bb35ee0e888e1f1db0c05ee67d7ecb69858"
	iocV09CRLFDigest = "40a9b5f7cc9a32a1d5a3df830bb1f1b9bd761fb672f7aa3f5c21d69d09c9c627"
	iocV08Digest     = "ca66c481c8ef00487a6f3c2ea6332a494295ad073efa45d670f32cd706d96f6b"
	iocV08CRLFDigest = "e68070180b837c5ddb71d0e09bc94e5f8eeeb9192fab6d40d2a5616c2ec26623"
	iocV07Digest     = "ad247c732f80ee559a45c71b4306bfda1539ad85aa52270041ce920897bbe34d"
	iocV07CRLFDigest = "e17dcaf59cc848a51f51c3ed02dc93ba1acefc22c165bcef9d15fe82c7c4ba96"
	iocV06Digest     = "5a59b122ce9d2f35cef5372fd5d2c4de87cb0e03f97d28e3c5f175988e871b19"
	iocV06CRLFDigest = "a848467aaacf73607325f4dc744538469c7d1e36f73bb46a39d761e937f96755"
	iocV05Digest     = "4b1611f527d2c0b439088b8646387ce97e740130705c228d858765fa32e63f50"
	iocV05CRLFDigest = "4e79df24150f29d3c17756bdf43d36d2497c77abaa56302f1e7bd6689091dc98"
	iocV03Digest     = "908e528c747078a06679c80a61fb4a23da618ccc5411fb779625634d84cf2131"
)

type iocInputs struct {
	artifacts  map[string]string
	textHashes map[string]string
	fileHashes map[string]string
	// Only original APKs have signing certificates. DEX files remain in the
	// hash inventory. Missing unrelated text inputs affect overall coverage.
	signerFiles   map[string]string
	apksPreserved bool
	settings      *modules.PostureSettings
	apkScope      string
	complete      bool
}

func loadHeldIOC(ctx context.Context, entry database.RegistryEntry) (database.VerifiedIOC, func(), error) {
	release, err := updates.HoldSource(ctx, entry.StoreRoot)
	if err != nil {
		return database.VerifiedIOC{}, func() {}, err
	}
	stateHash := ""
	if offlineScope(ctx) != nil {
		stateHash, err = integrity.Digest(filepath.Join(entry.StoreRoot, "state.json"))
		if err != nil {
			release()
			return database.VerifiedIOC{}, func() {}, err
		}
	}
	loaded, err := database.LoadIOC(ctx, entry, time.Now().UTC())
	if err == nil {
		err = trackAcceptedIOC(ctx, entry, loaded, stateHash)
	}
	if err != nil {
		release()
		return database.VerifiedIOC{}, func() {}, err
	}
	if scope := offlineScope(ctx); scope != nil {
		scope.sourceReleases = append(scope.sourceReleases, release)
		return loaded, func() {}, nil
	}
	return loaded, release, nil
}

// Additional logs cannot stand in for a missing requested input.
func completeAcquisition(text map[string]string, extended bool, capture *apkCapture, apkRequested bool) bool {
	for _, op := range acquisitionOperations(extended) {
		if strings.TrimSpace(text[string(op)]) == "" {
			return false
		}
	}
	if capture == nil {
		return !apkRequested
	}
	return capture.Complete && capture.preservedAllAPKs()
}

func replayExtended(text map[string]string, acquisition *model.Acquisition, capture *apkCapture) bool {
	if capture != nil || (acquisition != nil && (acquisition.ExtendedConsent || acquisition.APKConsent)) {
		return true
	}
	for _, op := range policy.ExtendedOperations() {
		if _, present := text[string(op)]; present {
			return true
		}
	}
	return false
}

// analyzeIOC preserves the actual database snapshot, provenance and every missing analysis step.
func (s *Service) analyzeIOC(ctx context.Context, r *model.Report, v *vault.Vault, log *audit.Log, artifacts, hashes map[string]string, settings *modules.PostureSettings, loaded database.VerifiedIOC, preflightError error, capture *apkCapture, extended, apkRequested bool) error {
	inputs := iocInputs{artifacts: artifacts, textHashes: hashes, fileHashes: apkHashes(capture), settings: settings, complete: completeAcquisition(artifacts, extended, capture, apkRequested)}
	inputs.bindAPKs(capturedAPKSignatureInputs(capture), apkRequested && capture.preservedAllAPKs())
	if err := analyzeIOCInputs(ctx, s.config, r, v, log, inputs, loaded, preflightError); err != nil {
		return err
	}
	if preflightError == nil && canCheckReferences(ctx, s.config) {
		inputs := liveReferenceInputs(r, capture != nil)
		if len(inputs) > 0 {
			return compareAndroidReferences(ctx, s.config, r, v, log, loaded, inputs, 0)
		}
	}
	return nil
}

func (in *iocInputs) bindAPKs(apks []apkSignatureInput, preserved bool) {
	in.signerFiles = make(map[string]string, len(apks))
	in.apksPreserved = preserved && len(apks) > 0
	for _, apk := range apks {
		if apk.hash == "" || in.fileHashes[apk.name] != apk.hash || in.signerFiles[apk.name] != "" {
			in.apksPreserved = false
			continue
		}
		in.signerFiles[apk.name] = apk.hash
	}
}

func preserveIOCDatabase(v *vault.Vault, raw []byte) error {
	const name = "ioc.database.json"
	for _, entry := range v.Entries {
		if entry.Name == name {
			if entry.Size != len(raw) || entry.SHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
				return fmt.Errorf("IOC snapshot differs from the database already preserved in the case")
			}
			_, err := v.ReadVerified(name)
			return err
		}
	}
	return v.Put(name, raw)
}

func analyzeIOCInputs(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, inputs iocInputs, loaded database.VerifiedIOC, preflightError error) error {
	if err := checkpointOfflineIntegrity(ctx); err != nil {
		return err
	}
	health := model.Check{ID: "database-health", Status: "NOT_AVAILABLE", Reason: "No signed IOC source enrolled", Tool: "guard-database/0.2"}
	analysis := model.Check{ID: "spyware-ioc", Status: "NOT_AVAILABLE", Reason: "No signed IOC source enrolled; no spyware detection claim", Tool: "stix2-ioc"}
	prefix := "ioc"
	incomplete := "one or more requested acquisition inputs are incomplete"
	if inputs.apkScope != "" {
		health.ID = inputs.apkScope + "-ioc-database-health"
		analysis.ID = inputs.apkScope + "-apk-dex-ioc"
		prefix = inputs.apkScope + ".ioc"
		incomplete = "some preserved APKs could not be fully processed for DEX coverage"
	}
	if err := recordMobileFiles(r, v, prefix, inputs.fileHashes); err != nil {
		return err
	}
	if c.IOC == nil {
		r.Checks = append(r.Checks, health, analysis)
		return nil
	}
	if preflightError != nil {
		health.Status = "BLOCKED"
		health.Reason = "Signed IOC source rejected before matching: " + preflightError.Error()
		analysis.Status = "BLOCKED"
		analysis.Reason = "Database preflight did not permit matching"
		r.Checks = append(r.Checks, health, analysis)
		return log.Append("database", c.IOC.Database.Component, "BLOCKED")
	}
	now := time.Now().UTC()
	var metadata updates.Metadata
	if e := json.Unmarshal(loaded.Activation.Metadata, &metadata); e != nil {
		return e
	}
	currentHealth := database.Health(loaded.Package.Source, loaded.Package.Bundle, now)
	if !metadata.Expires.After(now) {
		currentHealth = "EXPIRED"
	}
	health.ReasonCode = string(currentHealth)
	health.IndicatorDate = loaded.Package.Source.Updated.UTC().Format(time.DateOnly)
	health.Status = "COMPLETED"
	health.Reason = fmt.Sprintf("%s; source=%s; version=%s; signed sequence=%d; publisher=%s", currentHealth, loaded.Package.Source.ID, loaded.Package.Source.Version, loaded.Activation.Sequence, loaded.Package.Source.Publisher)
	describeCatalog(&health, loaded.Package.ReviewProvenance)
	describeCatalogMatch(&health, c.ConfigPath, loaded, now)
	if currentHealth != "CURRENT" {
		health.Status = "PARTIAL"
	}
	if currentHealth != "CURRENT" && currentHealth != "AGING" && currentHealth != "STALE" {
		health.Status = "BLOCKED"
		analysis.Status = "BLOCKED"
		analysis.Reason = "Database expired or failed integrity before analysis"
		r.Checks = append(r.Checks, health, analysis)
		return log.Append("database", c.IOC.Database.Component, "BLOCKED")
	}
	if e := preserveIOCDatabase(v, loaded.Raw); e != nil {
		return e
	}
	current := workers.MatchesDigest("ioc", c.IOC.SHA256)
	version9 := c.IOC.SHA256 == iocV09Digest || c.IOC.SHA256 == iocV09CRLFDigest
	version10 := c.IOC.SHA256 == iocV10Digest || c.IOC.SHA256 == iocV10CRLFDigest
	version13 := c.IOC.SHA256 == iocV13Digest || c.IOC.SHA256 == iocV13CRLFDigest
	version12 := c.IOC.SHA256 == iocV12Digest || c.IOC.SHA256 == iocV12CRLFDigest
	version11 := c.IOC.SHA256 == iocV11Digest || c.IOC.SHA256 == iocV11CRLFDigest
	withSigners := current || version13 || version12 || version11 || version10 || version9
	version8 := c.IOC.SHA256 == iocV08Digest || c.IOC.SHA256 == iocV08CRLFDigest
	version7 := c.IOC.SHA256 == iocV07Digest || c.IOC.SHA256 == iocV07CRLFDigest
	previous := c.IOC.SHA256 == iocV06Digest || c.IOC.SHA256 == iocV06CRLFDigest
	typed := withSigners || version8 || version7 || previous || c.IOC.SHA256 == iocV05Digest || c.IOC.SHA256 == iocV05CRLFDigest
	exact := typed || c.IOC.SHA256 == iocV03Digest
	if current {
		analysis.Tool = "stix2-ioc/" + iocWorkerVersion
	} else if version13 {
		analysis.Tool = "stix2-ioc/0.13.0"
	} else if version12 {
		analysis.Tool = "stix2-ioc/0.12.0"
	} else if version11 {
		analysis.Tool = "stix2-ioc/0.11.0"
	} else if version10 {
		analysis.Tool = "stix2-ioc/0.10.0"
	} else if version9 {
		analysis.Tool = "stix2-ioc/0.9.0"
	} else if version8 {
		analysis.Tool = "stix2-ioc/0.8.0"
	} else if version7 {
		analysis.Tool = "stix2-ioc/0.7.0"
	} else if previous {
		analysis.Tool = "stix2-ioc/0.6.0"
	} else if typed {
		analysis.Tool = "stix2-ioc/0.5.0"
	} else if exact {
		analysis.Tool = "stix2-ioc/0.3.0"
	}
	provenanceArtifact := prefix + ".provenance.json"
	provenance, e := json.Marshal(map[string]any{"registry": c.IOC.Database, "activation": loaded.Activation, "health": currentHealth, "assessed_at": now, "matcher_sha256": c.IOC.SHA256})
	if e != nil {
		return e
	}
	if e = v.Put(provenanceArtifact, provenance); e != nil {
		return e
	}
	r.Checks = append(r.Checks, health)
	if ctx.Err() != nil {
		analysis.Status = "NOT_RUN"
		analysis.Reason = "Session cancelled; matching was not started"
		r.Checks = append(r.Checks, analysis)
		return log.Append("analysis", analysis.ID, "NOT_RUN")
	}
	if c.PythonSandbox == nil {
		analysis.Status = "BLOCKED"
		analysis.Reason = "IOC matching requires the Linux OS sandbox; ordinary-process fallback is forbidden"
		r.Checks = append(r.Checks, analysis)
		return log.Append("analysis", analysis.ID, "BLOCKED")
	}
	if e = log.Append("analysis", analysis.ID, "STARTED"); e != nil {
		return e
	}
	var signers, historical []modules.IOCSigner
	var signerComplete bool
	if withSigners && len(inputs.fileHashes) > 0 {
		signers, signerComplete, e = readIOCSigners(r, v, inputs, &historical)
		if e != nil {
			return e
		}
	}
	result, e := modules.RunIOCWithSigners(ctx, c.Python, c.PythonSHA256, c.IOC.Script, c.IOC.SHA256, c.PythonSandbox, loaded.Package.Bundle, inputs.artifacts, inputs.textHashes, inputs.fileHashes, signers, signerComplete, now)
	analysis.Status = "FAILED"
	analysis.Reason = "IOC worker failed, exceeded limits, or returned invalid coverage; no fallback"
	if e != nil {
		if failureError := preserveWorkerFailure(v, prefix+".failure.json", e); failureError != nil {
			return failureError
		}
	}
	if e == nil {
		analysis.Status = result.Status
		if withSigners {
			analysis.IOC = &model.IOCCoverage{Supported: result.Supported, Unsupported: result.Unsupported, Inactive: result.Inactive, Incomplete: result.Unassessed, Types: result.PatternCoverage}
		}
		analysis.Reason = fmt.Sprintf("%d supported patterns; %d unsupported; %d inactive; %d supported patterns with incomplete input; %d captured artifacts; %s", result.Supported, result.Unsupported, result.Inactive, result.Unassessed, result.ArtifactCount, result.Isolation)
		if withSigners || version8 || version7 {
			analysis.Reason = fmt.Sprintf("%d patterns fully assessed with available inputs; ", result.Supported-result.Unassessed) + analysis.Reason
		}
		if withSigners && len(inputs.signerFiles) > 0 {
			identified := make(map[string]bool)
			for _, signer := range signers {
				identified[signer.Artifact] = true
			}
			analysis.Reason += fmt.Sprintf(". Verified signer fingerprints were available for %d of %d preserved APKs", len(identified), len(inputs.signerFiles))
		}
		if inputs.apkScope != "" {
			scope := "APK/DEX SHA-256 matching"
			if withSigners {
				scope += " and available verified APK signer fingerprints"
			}
			analysis.Reason = scope + "; " + analysis.Reason
		}
		if result.Supported == 0 {
			analysis.Status = "PARTIAL"
			analysis.Reason += "; no active supported indicators were available"
		}
		if health.Status != "COMPLETED" {
			analysis.Status = "PARTIAL"
			analysis.Reason += "; signed indicator source freshness: " + string(currentHealth)
		}
		if !inputs.complete {
			analysis.Status = "PARTIAL"
			analysis.Reason += "; " + incomplete
		}
		r.Limitations = append(r.Limitations, result.Limitations...)
		data, err := json.Marshal(result)
		if err != nil {
			return err
		}
		analysis.Artifact = prefix + ".analysis.json"
		if err = v.Put(analysis.Artifact, data); err != nil {
			return err
		}
		if (current || version13 || version12) && len(historical) > 0 {
			if err := compareHistoricalJAR(ctx, c, r, v, log, inputs, loaded, prefix, provenanceArtifact, historical, &analysis, now); err != nil {
				return err
			}
		}
		start := len(r.Findings)
		appendIOCFindings(r, result, indicatorAssessment(analysis.Tool, analysis.Artifact, provenanceArtifact, loaded.Package.Source, exact))
		if typed && inputs.settings != nil {
			corroboratePackageIOCs(r.Findings[start:], result.PackageMatches, inputs.settings.Accessibility)
		}
	}
	r.Checks = append(r.Checks, analysis)
	return log.Append("analysis", analysis.ID, analysis.Status)
}

// Assign context before AppendFinding measures the summary and records provenance.
func appendIOCFindings(r *model.Report, result modules.IOCResponse, assessment model.FindingAssessment) {
	for _, finding := range result.Findings {
		a := assessment
		if digest := result.CertificateMatches[finding.ID]; len(digest) == 32 || len(digest) == 40 {
			a.Classification, a.Match = model.UncorroboratedAnomaly, "CONTEXTUAL"
			algorithm := "MD5"
			if len(digest) == 40 {
				algorithm = "SHA-1"
			}
			a.ConfidenceRationale = "A legacy " + algorithm + " fingerprint of a verified signer matched. Confirm using independent certificate evidence and SHA-256."
		} else if digest != "" {
			a.ConfidenceRationale = "The SHA-256 fingerprint of a verified APK signing certificate matched. Review apk.signatures.json and the original package. This does not establish infection."
		} else if result.NumericHosts[finding.ID] != "" {
			a.Classification, a.Match = model.UncorroboratedAnomaly, "CONTEXTUAL"
			a.ConfidenceRationale = "An exact IPv4 token matched a domain indicator containing an IP address. Check the source type and time of use. The text does not establish a connection."
			a.FalsePositive = "Shared or reassigned addresses can belong to unrelated services."
		} else if result.PackageFileMatches[finding.ID] != "" {
			a.Classification, a.Match = model.UncorroboratedAnomaly, "CONTEXTUAL"
			a.ConfidenceRationale = "Android package metadata references a matching path or file name. This cannot establish file identity or contents."
			a.FalsePositive = "Unrelated packages can use the same file name or path."
		} else if finding.Artifact == "processes.txt" {
			// This is a text snapshot. Even a digest of this artifact would
			// authenticate the listing, not the executable behind a process.
			// Keep every citation, including names also used by Android services.
			a.Classification, a.Match = model.UncorroboratedAnomaly, "CONTEXTUAL"
			a.ConfidenceRationale = "The Android process list contains a matching observation. This snapshot cannot establish executable identity or malicious activity."
			a.FalsePositive = "System services can share names with indicators documented for other platforms. Android legitimately uses gatekeeperd. Process names may also be truncated or imitated."
		} else if finding.Artifact == "logcat.txt" || finding.Artifact == "logcat-crash.txt" {
			a.Classification, a.Match = model.UncorroboratedAnomaly, "CONTEXTUAL"
			a.ConfidenceRationale = "A log entry references an indicator. It cannot establish file presence, communication or a connection."
		}
		appendAssessedFindings(r, []model.Finding{finding}, a)
	}
}

// Read only the just-produced verifier inventory bound to this analysis.
// Claimed package metadata, certificate chains and source stamps are not signing identities.
func verifiedIOCSigners(r *model.Report, v *vault.Vault, in iocInputs) ([]modules.IOCSigner, bool, error) {
	return readIOCSigners(r, v, in, nil)
}

// Historical certificates have a separate output channel. MVT and the primary
// IOC matcher only see signers accepted under the normal verification policy.
func readIOCSigners(r *model.Report, v *vault.Vault, in iocInputs, historical *[]modules.IOCSigner) ([]modules.IOCSigner, bool, error) {
	return readSignerInventory(r, v, in, historical, nil)
}

func readSignerInventory(r *model.Report, v *vault.Vault, in iocInputs, historical *[]modules.IOCSigner, selection *mvtSDKSelection) ([]modules.IOCSigner, bool, error) {
	expected := in.signerFiles
	if expected == nil { // MVT supplies only its preserved APK list.
		expected = in.fileHashes
	}
	id := "package-signatures"
	if in.apkScope != "" {
		id = in.apkScope + "-apk-signatures"
	}
	for _, check := range r.Checks {
		if check.ID != id || check.Artifact != apkSignatureArtifact {
			continue
		}
		raw, err := v.ReadVerified(check.Artifact)
		if err != nil {
			return nil, false, err
		}
		var inventory apkSignatureInventory
		if check.ArtifactSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) || json.Unmarshal(raw, &inventory) != nil || inventory.Schema != 1 {
			return nil, false, fmt.Errorf("APK signer inventory integrity mismatch")
		}
		legacy := map[string]legacySignature{}
		for _, record := range inventory.Legacy {
			if record.Historical != nil && (record.Status != "NOT_VERIFIED" || len(record.Leaves) != 0 ||
				len(record.Historical.Leaves) > 16 || (len(record.Historical.Leaves) > 0) != (record.Historical.Status == "VERIFIED_API_23")) {
				return nil, false, fmt.Errorf("conflicting API 23 certificate evidence")
			}
			if _, exists := legacy[record.Artifact]; exists || len(record.Leaves) > 16 || len(record.Leaves) > 0 && record.Status != "VERIFIED_API_26" || record.SHA256 == "" || record.SHA256 != expected[record.Artifact] || inventory.LegacyRuntime == "" || inventory.LegacyRuntime != process.APKSignerManifestDigest() {
				return nil, false, fmt.Errorf("legacy certificate source mismatch")
			}
			legacy[record.Artifact] = record
		}
		var signers, older []modules.IOCSigner
		seen := map[string]bool{}
		complete := in.apksPreserved && len(inventory.Skipped) == 0 &&
			(check.Status == "COMPLETED" || check.Status == "PARTIAL") && check.ReasonCode == ""
		for _, batch := range inventory.Batches {
			for _, row := range batch.Rows {
				if row.SHA256 == "" || expected[row.Artifact] != row.SHA256 || seen[row.Artifact] {
					return nil, false, fmt.Errorf("APK signer input differs from current file inventory")
				}
				seen[row.Artifact] = true
				if row.Status == "FAILED" || row.Status == "NOT_RUN" {
					complete = false
					continue
				}
				if err := row.ValidateSavedSigners(); err != nil {
					return nil, false, err
				}
				if row.Status != "VERIFIED" && row.Status != "NOT_PRESENT" ||
					row.Reason == "JAR_DECLARES_V2_BLOCK_MISSING" ||
					row.V3 != nil && row.V3.Status != "VERIFIED" ||
					row.V31 != nil && (row.V31Rotation == nil || row.V31Rotation.Status != "VERIFIED") {
					complete = false
				}
				list := verifiedSignerLeaves(row)
				if old, ok := legacy[row.Artifact]; ok {
					if row.Status != "NOT_PRESENT" || row.V3 != nil || row.V31 != nil {
						return nil, false, fmt.Errorf("conflicting legacy certificate evidence")
					}
					leaves := old.Leaves
					if old.Historical != nil {
						if row.Reason != "JAR_DECLARES_V2_BLOCK_MISSING" {
							return nil, false, fmt.Errorf("historical certificate lacks v2 discrepancy")
						}
						leaves = old.Historical.Leaves
					}
					distinct := map[string]bool{}
					for _, leaf := range leaves {
						if distinct[leaf.SHA256] {
							return nil, false, fmt.Errorf("duplicate legacy certificate")
						}
						distinct[leaf.SHA256] = true
						for size, digest := range map[int]string{64: leaf.SHA256, 40: leaf.SHA1, 32: leaf.MD5} {
							if _, err := hex.DecodeString(digest); err != nil || len(digest) != size || digest != strings.ToLower(digest) {
								return nil, false, fmt.Errorf("invalid legacy certificate digest")
							}
						}
						signer := modules.IOCSigner{Artifact: row.Artifact, SHA256: leaf.SHA256, SHA1: leaf.SHA1, MD5: leaf.MD5}
						if old.Historical != nil {
							older = append(older, signer)
						} else {
							list = append(list, signer)
						}
					}
					delete(legacy, row.Artifact)
				}
				if len(list) == 0 {
					complete = false
				}
				if selection != nil && len(list) > 1 {
					list = selection.selectLeaf(row, list)
				}
				signers = append(signers, list...)
			}
		}
		if len(legacy) != 0 {
			return nil, false, fmt.Errorf("unbound legacy certificate evidence")
		}
		if historical != nil {
			*historical = older
		}
		return signers, complete && len(signers) > 0 && len(seen) == len(expected), nil
	}
	return nil, false, nil
}

func verifiedSignerLeaves(row modules.APKSignatureResult) []modules.IOCSigner {
	var out []modules.IOCSigner
	seen := map[string]bool{}
	add := func(s modules.APKV2Signer) {
		if !seen[s.CertificateSHA256] {
			seen[s.CertificateSHA256] = true
			out = append(out, modules.IOCSigner{Artifact: row.Artifact, SHA256: s.CertificateSHA256, SHA1: s.CertificateSHA1, MD5: s.CertificateMD5})
		}
	}
	if row.Status == "VERIFIED" {
		for _, s := range row.V2Signers {
			add(s)
		}
	}
	if row.V3 != nil && row.V3.Status == "VERIFIED" {
		for _, s := range row.V3.Signers {
			add(s.APKV2Signer)
		}
	}
	if row.V31 != nil && row.V31.Status == "VERIFIED" && row.V31Rotation != nil && row.V31Rotation.Status == "VERIFIED" {
		for _, s := range row.V31.Signers {
			add(s.APKV2Signer)
		}
	}
	return out
}
