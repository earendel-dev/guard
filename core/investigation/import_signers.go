package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

const qfSignerCorrelations = "androidqf.signer-correlations.json"

type qfSignerCorrelation struct {
	Package             string   `json:"reported_package"`
	FileIndex           int      `json:"file_index"`
	ClaimSHA256         string   `json:"reported_certificate_sha256"`
	APK                 string   `json:"apk_artifact,omitempty"`
	APKSHA256           string   `json:"apk_sha256,omitempty"`
	Status              string   `json:"status"`
	VerifiedSchemes     []string `json:"verified_schemes,omitempty"`
	SignerMatchSchemes  []string `json:"signer_match_schemes,omitempty"`
	LineageMatchSchemes []string `json:"ancestor_match_schemes,omitempty"`
}

type qfSignerCorrelationInventory struct {
	Schema            int                    `json:"schema"`
	PackageInventory  string                 `json:"package_inventory"`
	PackageSHA256     string                 `json:"package_inventory_sha256"`
	SignatureArtifact string                 `json:"signature_inventory,omitempty"`
	SignatureSHA256   string                 `json:"signature_inventory_sha256,omitempty"`
	Rows              []qfSignerCorrelation  `json:"rows"`
	PackageRows       []qfPackageCorrelation `json:"package_rows,omitempty"`
}

type qfPackageCorrelation struct {
	Reported  string `json:"reported_package"`
	FileIndex int    `json:"file_index"`
	APK       string `json:"apk_artifact,omitempty"`
	APKSHA256 string `json:"apk_sha256,omitempty"`
	Manifest  string `json:"manifest_package,omitempty"`
	Status    string `json:"status"`
}

const (
	qfSignerMatch        = "MATCHED_VERIFIED_SIGNER"
	qfAncestorMatch      = "MATCHED_VERIFIED_ROTATION_ANCESTOR"
	qfNoSignerMatch      = "NO_MATCH_IN_VERIFIED_SCHEMES"
	qfNoVerifiedSigner   = "NO_VERIFIED_SIGNERS"
	qfAPKVerificationGap = "APK_VERIFICATION_NOT_RUN"
	qfAPKNotPreserved    = "APK_NOT_PRESERVED"
	qfSourceConflict     = "CONFLICTING_COLLECTOR_CLAIMS"
	qfManifestMatch      = "MATCHED_AUTHENTICATED_MANIFEST_PACKAGE"
	qfManifestMismatch   = "DIFFERENT_AUTHENTICATED_MANIFEST_PACKAGE"
	qfManifestGap        = "MANIFEST_PACKAGE_NOT_AVAILABLE"
)

// correlateAndroidQFSigners compares two records freshly generated in this
// case. Historical records retain their separate, remapped artifact names.
func correlateAndroidQFSigners(ctx context.Context, r *model.Report, v *vault.Vault, log *audit.Log) error {
	check := model.Check{ID: "androidqf-reported-signer-correlation", Status: "NOT_AVAILABLE",
		Reason: "No unambiguous AndroidQF package inventory was available", Tool: "guard-androidqf-signer-correlation/1"}
	identity := model.Check{ID: "androidqf-manifest-package-correlation", Status: check.Status, Reason: check.Reason, Tool: check.Tool}
	entries := map[string]vault.Entry{}
	for _, entry := range v.Entries {
		entries[entry.Name] = entry
	}
	if ctx.Err() != nil {
		check.Status, check.Reason = "NOT_RUN", "APK signer correlation was cancelled"
		identity.Status, identity.Reason = "NOT_RUN", "Manifest package correlation was cancelled"
	} else if packages, ok := entries[qfPackageInventory]; ok {
		if err := checkpointOfflineIntegrity(ctx); err != nil {
			return err
		}
		var err error
		if err = recordQFSignerCorrelations(v, &check, &identity, packages, entries[apkSignatureArtifact]); err != nil {
			return err
		}
	}
	r.Checks = append(r.Checks, check, identity)
	if err := log.Append("analysis", check.ID, check.Status); err != nil {
		return err
	}
	return log.Append("analysis", identity.ID, identity.Status)
}

func recordQFSignerCorrelations(v *vault.Vault, check, identity *model.Check, packageEntry, signatureEntry vault.Entry) error {
	start := time.Now().UTC()
	raw, err := v.ReadVerified(packageEntry.Name)
	if err != nil {
		return err
	}
	var packages qfPackages
	if err = json.Unmarshal(raw, &packages); err != nil || packages.Schema != 1 {
		return errors.New("could not decode the generated AndroidQF package inventory")
	}
	rowsByArtifact := map[string]modules.APKSignatureResult{}
	if signatureEntry.Name != "" {
		raw, err = v.ReadVerified(signatureEntry.Name)
		if err != nil {
			return err
		}
		var signatures apkSignatureInventory
		if err = json.Unmarshal(raw, &signatures); err != nil || signatures.Schema != 1 || signatures.Profile != modules.APKSignatureProfile {
			return errors.New("could not decode the generated APK signature inventory")
		}
		for _, batch := range signatures.Batches {
			for _, row := range batch.Rows {
				if _, seen := rowsByArtifact[row.Artifact]; seen {
					return errors.New("duplicate APK artifact in the generated signature inventory")
				}
				rowsByArtifact[row.Artifact] = row
			}
		}
	}
	results := compareQFSignerClaims(packages, rowsByArtifact)
	packageResults := compareQFManifestPackages(packages, rowsByArtifact)
	output := qfSignerCorrelationInventory{
		Schema: 1, PackageInventory: packageEntry.Name, PackageSHA256: packageEntry.SHA256,
		SignatureArtifact: signatureEntry.Name, SignatureSHA256: signatureEntry.SHA256, Rows: results, PackageRows: packageResults,
	}
	if len(results) == 0 {
		check.Reason = "The AndroidQF package inventory contained no supported certificate fingerprint claims"
	}
	if len(packageResults) == 0 {
		identity.Reason = "The AndroidQF package inventory contained no file records to compare"
		return nil
	}
	raw, err = json.Marshal(output)
	if err != nil {
		return err
	}
	if err = v.Put(qfSignerCorrelations, raw); err != nil {
		return err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	finished := time.Now().UTC()
	identity.Artifact, identity.ArtifactSHA256 = qfSignerCorrelations, digest
	identity.Started, identity.Finished = &start, &finished
	matching, different := 0, 0
	for _, result := range packageResults {
		switch result.Status {
		case qfManifestMatch:
			matching++
		case qfManifestMismatch:
			different++
		}
	}
	identity.Status = correlationStatus(matching+different, matching, len(packageResults), packages.Unparsed)
	identity.Reason = fmt.Sprintf("%d package file records; %d match an authenticated manifest package, %d differ, %d could not be compared.",
		len(packageResults), matching, different, len(packageResults)-matching-different)
	if len(results) == 0 {
		return nil
	}
	counts := map[string]int{}
	for _, row := range results {
		counts[row.Status]++
	}
	matched := counts[qfSignerMatch] + counts[qfAncestorMatch]
	compared := matched + counts[qfNoSignerMatch]
	check.Status = correlationStatus(compared, matched, len(results), packages.Unparsed)
	check.Reason = fmt.Sprintf("%d reported fingerprints; %d match a verified APK signer, %d match a verified rotation ancestor only, %d differ from the verified schemes, %d collector conflicts and %d other unassessed claims.",
		len(results), counts[qfSignerMatch], counts[qfAncestorMatch], counts[qfNoSignerMatch], counts[qfSourceConflict], len(results)-compared-counts[qfSourceConflict])
	check.Artifact, check.ArtifactSHA256 = qfSignerCorrelations, digest
	check.Started, check.Finished = &start, &finished
	return nil
}

func correlationStatus(compared, matched, total, unparsed int) string {
	if compared == 0 {
		return "INCONCLUSIVE"
	}
	if matched == total && unparsed == 0 {
		return "COMPLETED"
	}
	return "PARTIAL"
}

func compareQFManifestPackages(packages qfPackages, signatures map[string]modules.APKSignatureResult) []qfPackageCorrelation {
	var results []qfPackageCorrelation
	for _, pkg := range packages.Packages {
		for index, file := range pkg.Files {
			row := qfPackageCorrelation{Reported: pkg.Name, FileIndex: index, APKSHA256: file.SourceAPKHash, Status: qfAPKNotPreserved}
			if file.PreservedAPK != nil {
				row.APK = file.PreservedAPK.Artifact
				row.Status = qfManifestGap
				result := signatures[row.APK]
				if result.SHA256 == row.APKSHA256 && result.Manifest != nil && result.Manifest.Status == "READ" {
					row.Manifest = result.Manifest.Package
					row.Status = qfManifestMismatch
					if row.Manifest == row.Reported {
						row.Status = qfManifestMatch
					}
				}
			}
			results = append(results, row)
		}
	}
	return results
}

func compareQFSignerClaims(packages qfPackages, signatures map[string]modules.APKSignatureResult) []qfSignerCorrelation {
	type identity struct{ pkg, fingerprint string }
	claims := map[string]identity{}
	conflicts := map[string]bool{}
	for _, pkg := range packages.Packages {
		for _, file := range pkg.Files {
			if file.SourceAPKHash == "" {
				continue
			}
			old, seen := claims[file.SourceAPKHash]
			next := identity{pkg: pkg.Name}
			if file.SourceSigner != nil {
				next.fingerprint = file.SourceSigner.SHA256
			}
			if seen && (old.pkg != next.pkg || old.fingerprint != "" && next.fingerprint != "" && old.fingerprint != next.fingerprint) {
				conflicts[file.SourceAPKHash] = true
			}
			if !seen || old.fingerprint == "" {
				claims[file.SourceAPKHash] = next
			}
		}
	}

	results := make([]qfSignerCorrelation, 0, packages.SignerClaims)
	for _, pkg := range packages.Packages {
		for index, file := range pkg.Files {
			if file.SourceSigner == nil {
				continue
			}
			row := qfSignerCorrelation{Package: pkg.Name, FileIndex: index, ClaimSHA256: file.SourceSigner.SHA256, APKSHA256: file.SourceAPKHash}
			if file.PreservedAPK != nil {
				row.APK = file.PreservedAPK.Artifact
			}
			result, verified := signatures[row.APK]
			switch {
			case conflicts[row.APKSHA256] || file.SourceReportedError && file.SourceVerified != nil && *file.SourceVerified:
				row.Status = qfSourceConflict
			case row.APK == "":
				row.Status = qfAPKNotPreserved
			case !verified || result.SHA256 != row.APKSHA256 || result.Status == "NOT_RUN":
				row.Status = qfAPKVerificationGap
			default:
				compareQFSigner(&row, result)
			}
			results = append(results, row)
		}
	}
	return results
}

func compareQFSigner(row *qfSignerCorrelation, result modules.APKSignatureResult) {
	if result.Status == "VERIFIED" && len(result.V2Signers) > 0 {
		row.VerifiedSchemes = append(row.VerifiedSchemes, "v2")
		for _, signer := range result.V2Signers {
			if signer.CertificateSHA256 == row.ClaimSHA256 {
				row.SignerMatchSchemes = append(row.SignerMatchSchemes, "v2")
				break
			}
		}
	}
	compareV3 := func(scheme string, block *modules.APKV3Block) {
		if block == nil || block.Status != "VERIFIED" || len(block.Signers) == 0 {
			return
		}
		row.VerifiedSchemes = append(row.VerifiedSchemes, scheme)
		active, ancestor := false, false
		for _, signer := range block.Signers {
			active = active || signer.CertificateSHA256 == row.ClaimSHA256
			for _, certificate := range signer.Lineage {
				ancestor = ancestor || certificate.CertificateSHA256 != signer.CertificateSHA256 && certificate.CertificateSHA256 == row.ClaimSHA256
			}
		}
		if active {
			row.SignerMatchSchemes = append(row.SignerMatchSchemes, scheme)
		}
		if ancestor {
			row.LineageMatchSchemes = append(row.LineageMatchSchemes, scheme)
		}
	}
	compareV3("v3", result.V3)
	if result.V31Rotation != nil && result.V31Rotation.Status == "VERIFIED" {
		compareV3("v3.1", result.V31)
	}
	switch {
	case len(row.SignerMatchSchemes) > 0:
		row.Status = qfSignerMatch
	case len(row.LineageMatchSchemes) > 0:
		row.Status = qfAncestorMatch
	case len(row.VerifiedSchemes) > 0:
		row.Status = qfNoSignerMatch
	default:
		row.Status = qfNoVerifiedSigner
	}
}
