package investigation

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

const qfPackageInventory = "androidqf.packages.json"

var qfPackageName = regexp.MustCompile(`^(android|[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+)$`)

type qfSourceSigner struct {
	SHA256             string `json:"Sha256"`
	Subject            string `json:"Subject"`
	Issuer             string `json:"Issuer"`
	SignatureAlgorithm string `json:"SignatureAlgorithm"`
}

type qfSourcePackage struct {
	Name       string          `json:"name"`
	Installer  string          `json:"installer"`
	UID        json.RawMessage `json:"uid"`
	Disabled   json.RawMessage `json:"disabled"`
	System     json.RawMessage `json:"system"`
	ThirdParty json.RawMessage `json:"third_party"`
	Files      []struct {
		Path                json.RawMessage `json:"path"`
		SHA256              string          `json:"sha256"`
		Certificate         qfSourceSigner  `json:"certificate"`
		VerifiedCertificate *bool           `json:"verified_certificate"`
		CertificateError    string          `json:"certificate_error"`
	} `json:"files"`
}

type qfAPKReference struct {
	Artifact    string `json:"artifact"`
	Occurrences int    `json:"occurrences"`
}

type qfAPKObservation struct {
	SourcePath          string          `json:"source_path,omitempty"`
	SourceAPKHash       string          `json:"source_apk_sha256,omitempty"`
	PreservedAPK        *qfAPKReference `json:"preserved_apk,omitempty"`
	SourceSigner        *qfSourceSigner `json:"source_signer,omitempty"`
	SourceVerified      *bool           `json:"source_verified_certificate,omitempty"`
	SourceReportedError bool            `json:"source_reported_certificate_error,omitempty"`
}

type qfPackageObservation struct {
	Name          string             `json:"name"`
	Installer     string             `json:"source_installer,omitempty"`
	UID           *uint32            `json:"source_uid,omitempty"`
	Disabled      *bool              `json:"source_disabled,omitempty"`
	System        *bool              `json:"source_system,omitempty"`
	ThirdParty    *bool              `json:"source_third_party,omitempty"`
	ClassConflict bool               `json:"source_classification_conflict,omitempty"`
	Files         []qfAPKObservation `json:"files"`
}

type qfPackages struct {
	Schema          int                    `json:"schema"`
	SourceArtifact  string                 `json:"source_artifact"`
	SourceSHA256    string                 `json:"source_sha256"`
	Packages        []qfPackageObservation `json:"packages"`
	InstallerClaims int                    `json:"installer_claims"`
	UIDClaims       int                    `json:"uid_claims,omitempty"`
	ClassConflicts  int                    `json:"classification_conflicts,omitempty"`
	SignerClaims    int                    `json:"signer_claims"`
	FilesMatched    int                    `json:"files_matched_by_digest"`
	FilesUnmatched  int                    `json:"files_without_digest_match"`
	PathsReported   int                    `json:"paths_reported,omitempty"`
	DigestsMissing  int                    `json:"digests_not_reported,omitempty"`
	Unparsed        int                    `json:"unparsed_fields_or_rows"`
}

func appendAndroidQFPackageInventory(r *model.Report, v *vault.Vault, imported acquisition.Import) error {
	check := model.Check{ID: "androidqf-package-metadata", Status: "NOT_AVAILABLE", Reason: "No packages.json was preserved", Tool: "guard-androidqf-packages/1"}
	if !imported.Complete || imported.SourceIntegrity == "FAILED" {
		check.Status, check.Reason = "NOT_RUN", "The source capture was incomplete or its integrity checks failed"
		r.Checks = append(r.Checks, check)
		return nil
	}
	var metadata *acquisition.ImportedFile
	apks := map[string]qfAPKReference{}
	for i := range imported.Files {
		file := &imported.Files[i]
		if file.Status != "PRESERVED" {
			continue
		}
		if path.Base(file.Path) == "packages.json" {
			if metadata != nil {
				check.Status, check.Reason = "INCONCLUSIVE", "Multiple packages.json files were preserved. The source inventory is ambiguous."
				r.Checks = append(r.Checks, check)
				return nil
			}
			metadata = file
		}
		if digest := qfDigest(file.SHA256); digest != "" && isImportedAPK(file.Path) {
			ref := apks[digest]
			if ref.Artifact == "" {
				ref.Artifact = file.Artifact
			}
			ref.Occurrences++
			apks[digest] = ref
		}
	}
	if metadata == nil {
		r.Checks = append(r.Checks, check)
		return nil
	}
	check.Artifact, check.ArtifactSHA256 = metadata.Artifact, metadata.SHA256
	check.Status = "INCONCLUSIVE"
	check.Reason = "packages.json is empty, malformed, ambiguous or larger than the supported inventory"
	if metadata.Size <= 2<<20 {
		data, err := v.ReadVerified(metadata.Artifact)
		if err != nil {
			return err
		}
		if inventory := parseQFPackages(data, *metadata, apks); inventory != nil {
			encoded, err := json.Marshal(inventory)
			if err != nil {
				return err
			}
			if err = v.Put(qfPackageInventory, encoded); err != nil {
				return err
			}
			check.Status = "COMPLETED"
			if inventory.Unparsed > 0 || inventory.ClassConflicts > 0 || inventory.FilesUnmatched > 0 || len(inventory.Packages) == 0 {
				check.Status = "PARTIAL"
			}
			check.Reason = fmt.Sprintf("%d package rows, %d reported installers, %d reported UIDs, %d classification conflicts, "+
				"%d reported APK paths and %d reported signer fingerprints. %d APK records matched preserved files by digest, %d lacked a reported digest and %d had a malformed or unmatched digest. %d fields or rows could not be parsed. "+
				"The metadata preserves the collector's claims. See %s.", len(inventory.Packages), inventory.InstallerClaims, inventory.UIDClaims,
				inventory.ClassConflicts, inventory.PathsReported, inventory.SignerClaims, inventory.FilesMatched, inventory.DigestsMissing, inventory.FilesUnmatched-inventory.DigestsMissing, inventory.Unparsed, qfPackageInventory)
		}
	}
	r.Checks = append(r.Checks, check)
	return nil
}

func parseQFPackages(data []byte, source acquisition.ImportedFile, apks map[string]qfAPKReference) *qfPackages {
	var rows []qfSourcePackage
	if len(data) > 2<<20 || !utf8.Valid(data) || !evidenceJSONUnambiguous(data) || json.Unmarshal(data, &rows) != nil || rows == nil || len(rows) > 4096 {
		return nil
	}
	inventory := &qfPackages{Schema: 1, SourceArtifact: source.Artifact, SourceSHA256: source.SHA256, Packages: []qfPackageObservation{}}
	names := make(map[string]int, len(rows))
	fileCount := 0
	for _, row := range rows {
		names[row.Name]++
		fileCount += len(row.Files)
		if fileCount > 8192 {
			return nil
		}
	}
	for _, row := range rows {
		if len(row.Name) > 255 || !qfPackageName.MatchString(row.Name) || names[row.Name] != 1 {
			inventory.Unparsed++
			continue
		}
		pkg := qfPackageObservation{Name: row.Name, Files: []qfAPKObservation{}}
		if row.Installer != "" && row.Installer != "null" {
			if len(row.Installer) <= 255 && qfPackageName.MatchString(row.Installer) {
				pkg.Installer = row.Installer
				inventory.InstallerClaims++
			} else {
				inventory.Unparsed++
			}
		}
		inventory.recordPackageState(&pkg, row)
		for _, file := range row.Files {
			observation := qfAPKObservation{SourceAPKHash: qfDigest(file.SHA256), SourceReportedError: file.CertificateError != ""}
			if len(file.Path) != 0 && string(file.Path) != "null" {
				var location string
				if json.Unmarshal(file.Path, &location) != nil || len(location) > 4096 || strings.ContainsFunc(location, unicode.IsControl) ||
					(location != "" && (!path.IsAbs(location) || path.Clean(location) != location)) {
					inventory.Unparsed++
				} else if location != "" {
					observation.SourcePath = location
					inventory.PathsReported++
				}
			}
			if ref, ok := apks[observation.SourceAPKHash]; ok {
				observation.PreservedAPK = &ref
				inventory.FilesMatched++
			} else {
				inventory.FilesUnmatched++
			}
			if file.SHA256 == "" {
				inventory.DigestsMissing++
			}
			if file.SHA256 != "" && observation.SourceAPKHash == "" {
				inventory.Unparsed++
			}
			certificate := file.Certificate
			certificate.SHA256 = qfDigest(file.Certificate.SHA256)
			if certificate.SHA256 != "" && len(certificate.Subject) <= 1024 && len(certificate.Issuer) <= 1024 && len(certificate.SignatureAlgorithm) <= 128 {
				observation.SourceSigner = &certificate
				observation.SourceVerified = file.VerifiedCertificate
				inventory.SignerClaims++
				if observation.SourceReportedError && file.VerifiedCertificate != nil && *file.VerifiedCertificate {
					inventory.Unparsed++
				}
			} else if file.Certificate != (qfSourceSigner{}) || (file.VerifiedCertificate != nil && *file.VerifiedCertificate) {
				inventory.Unparsed++
			}
			pkg.Files = append(pkg.Files, observation)
		}
		inventory.Packages = append(inventory.Packages, pkg)
	}
	return inventory
}

func (inventory *qfPackages) recordPackageState(pkg *qfPackageObservation, row qfSourcePackage) {
	if text := string(bytes.TrimSpace(row.UID)); text != "" && text != "null" {
		if uid, valid := androidNumericID(text); valid {
			pkg.UID = &uid
			inventory.UIDClaims++
		} else {
			inventory.Unparsed++
		}
	}
	pkg.Disabled = inventory.recordPackageFlag(row.Disabled)
	pkg.System = inventory.recordPackageFlag(row.System)
	pkg.ThirdParty = inventory.recordPackageFlag(row.ThirdParty)
	if pkg.System != nil && *pkg.System && pkg.ThirdParty != nil && *pkg.ThirdParty {
		pkg.ClassConflict = true
		inventory.ClassConflicts++
	}
}

func (inventory *qfPackages) recordPackageFlag(raw json.RawMessage) *bool {
	switch text := string(bytes.TrimSpace(raw)); text {
	case "true", "false":
		value := text == "true"
		return &value
	case "", "null":
	default:
		inventory.Unparsed++
	}
	return nil
}

func qfDigest(input string) string {
	if len(input) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(input); err != nil {
		return ""
	}
	return strings.ToLower(input)
}

// evidenceJSONUnambiguous rejects duplicates, invalid Unicode and excessive
// nesting before typed decoding can conflate different original values.
func evidenceJSONUnambiguous(data []byte) bool {
	if !validEvidenceUnicode(data) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 32 {
			return false
		}
		t, err := decoder.Token()
		if err != nil {
			return false
		}
		start, container := t.(json.Delim)
		if !container {
			return true
		}
		keys := map[string]bool{}
		for decoder.More() {
			if start == '{' {
				token, err := decoder.Token()
				key, ok := token.(string)
				key = strings.ToLower(key)
				if err != nil || !ok || keys[key] {
					return false
				}
				keys[key] = true
			}
			if !value(depth + 1) {
				return false
			}
		}
		_, err = decoder.Token()
		return err == nil
	}
	if !value(0) {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

// encoding/json replaces unpaired surrogate escapes with a replacement rune.
// Original evidence may contain that rune legitimately, so check escapes first.
func validEvidenceUnicode(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	for slash := bytes.IndexByte(data, '\\'); slash >= 0; slash = bytes.IndexByte(data, '\\') {
		data = data[slash+1:]
		if len(data) == 0 {
			return false
		}
		if data[0] != 'u' {
			data = data[1:]
			continue
		}
		if len(data) < 5 {
			return false
		}
		first, err := strconv.ParseUint(string(data[1:5]), 16, 16)
		if err != nil || first >= 0xdc00 && first <= 0xdfff {
			return false
		}
		data = data[5:]
		if first >= 0xd800 && first <= 0xdbff {
			if len(data) < 6 || data[0] != '\\' || data[1] != 'u' {
				return false
			}
			second, err := strconv.ParseUint(string(data[2:6]), 16, 16)
			if err != nil || second < 0xdc00 || second > 0xdfff {
				return false
			}
			data = data[6:]
		}
	}
	return true
}
