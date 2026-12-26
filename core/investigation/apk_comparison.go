package investigation

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

type APKVersionComparison struct {
	Schema     int                 `json:"schema"`
	Baseline   APKComparisonSource `json:"baseline"`
	Comparison APKComparisonSource `json:"comparison"`
	Rows       []APKComparisonRow  `json:"rows"`
}

type APKComparisonSource struct {
	CaseID          string `json:"case_id"`
	CheckStatus     string `json:"check_status"`
	InventoryStatus string `json:"inventory_status"`
	InventorySHA256 string `json:"inventory_sha256,omitempty"`
	Profile         string `json:"profile,omitempty"`
	Preserved       int    `json:"preserved"`
	Authenticated   int    `json:"authenticated"`
}

type APKComparisonRow struct {
	Package    string               `json:"package"`
	Split      string               `json:"split,omitempty"`
	Status     string               `json:"status"`
	Baseline   []APKVersionEvidence `json:"baseline"`
	Comparison []APKVersionEvidence `json:"comparison"`
	Signing    []APKSigningRange    `json:"signing,omitempty"`
	Stamp      *APKStampComparison  `json:"source_stamp,omitempty"`
}

type APKVersionEvidence struct {
	Artifact        string                  `json:"artifact"`
	SHA256          string                  `json:"sha256"`
	ManifestSHA256  string                  `json:"manifest_sha256"`
	LongVersionCode string                  `json:"long_version_code,omitempty"`
	ManifestSDK     *modules.APKManifestSDK `json:"manifest_sdk,omitempty"`
	longVersion     uint64
	signers         apkSigningEvidence
	stamp           *modules.APKSourceStamp
}

type apkPackageSplit struct {
	pkg   string
	split string
}

type apkComparisonInventory map[apkPackageSplit][]APKVersionEvidence

type authenticatedAPK struct {
	manifest modules.APKManifest
	signers  apkSigningEvidence
}

// CompareAPKVersions compares explicitly ordered evidence. A derivative case may
// contain the very same capture, so the order never implies chronology or device state.
func CompareAPKVersions(parent context.Context, baselineRoot, baselineKey, comparisonRoot, comparisonKey string, consent bool) (APKVersionComparison, error) {
	if !consent {
		return APKVersionComparison{}, errors.New("owner authorization required for both saved cases")
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	baseline, baselineReport, err := openAuthenticatedReport(ctx, baselineRoot, baselineKey)
	if err != nil {
		return APKVersionComparison{}, fmt.Errorf("baseline case: %w", err)
	}
	comparison, comparisonReport, err := openAuthenticatedReport(ctx, comparisonRoot, comparisonKey)
	if err != nil {
		return APKVersionComparison{}, fmt.Errorf("comparison case: %w", err)
	}
	if baseline.ID == comparison.ID {
		return APKVersionComparison{}, errors.New("select two distinct saved cases")
	}

	result := APKVersionComparison{Schema: 1, Rows: []APKComparisonRow{}}
	// The APK bytes determine the manifest and signing data. Conflicting claims about identical
	// bytes, whether within one case or across both cases, invalidate comparison.
	originals := map[string]authenticatedAPK{}
	var left, right apkComparisonInventory
	result.Baseline, left, err = loadAPKComparisonInventory(ctx, baseline, baselineReport, originals)
	if err != nil {
		return APKVersionComparison{}, fmt.Errorf("baseline APK inventory: %w", err)
	}
	result.Comparison, right, err = loadAPKComparisonInventory(ctx, comparison, comparisonReport, originals)
	if err != nil {
		return APKVersionComparison{}, fmt.Errorf("comparison APK inventory: %w", err)
	}
	packages := make([]apkPackageSplit, 0, len(left)+len(right))
	for key := range left {
		packages = append(packages, key)
	}
	for key := range right {
		if _, paired := left[key]; !paired {
			packages = append(packages, key)
		}
	}
	slices.SortFunc(packages, func(a, b apkPackageSplit) int {
		if a.pkg == b.pkg {
			return cmp.Compare(a.split, b.split)
		}
		return cmp.Compare(a.pkg, b.pkg)
	})
	for _, key := range packages {
		a, b := left[key], right[key]
		row := APKComparisonRow{
			Package: key.pkg, Split: key.split, Status: classifyAPKComparison(a, b), Baseline: a, Comparison: b,
		}
		if len(a) == 1 && len(b) == 1 {
			row.Signing = compareAPKSigning(a[0].signers, b[0].signers)
			row.Stamp = compareAPKStamps(a[0].stamp, b[0].stamp, a[0].SHA256 == b[0].SHA256)
		}
		result.Rows = append(result.Rows, row)
	}
	for _, source := range []*vault.Vault{baseline, comparison} {
		id, signature, err := vault.SignedCaseIdentity(source.Root)
		if err != nil || id != source.ID || signature != source.ManifestSignature() {
			return APKVersionComparison{}, errors.New("saved case identity changed during comparison")
		}
	}
	if err := ctx.Err(); err != nil {
		return APKVersionComparison{}, err
	}
	return result, nil
}

// CompareAPKVersions compares two saved cases without selecting either one in the current session.
func (s *Service) CompareAPKVersions(parent context.Context, baselineRoot, baselineKey, comparisonRoot, comparisonKey string, consent bool) (APKVersionComparison, error) {
	ctx, done, err := s.sourceTask(parent, "COMPARING_APK_VERSIONS", false)
	if err != nil {
		return APKVersionComparison{}, err
	}
	defer done()
	return CompareAPKVersions(ctx, baselineRoot, baselineKey, comparisonRoot, comparisonKey, consent)
}

func loadAPKComparisonInventory(ctx context.Context, opened *vault.Vault, report model.Report, originals map[string]authenticatedAPK) (APKComparisonSource, apkComparisonInventory, error) {
	source := APKComparisonSource{CaseID: opened.ID, CheckStatus: "NOT_RECORDED", InventoryStatus: "NO_INVENTORY"}
	entries := make(map[string]vault.Entry, len(opened.Entries))
	for _, entry := range opened.Entries {
		entries[entry.Name] = entry
	}
	var check *model.Check
	for i := range report.Checks {
		candidate := &report.Checks[i]
		if candidate.ID != "package-signatures" && candidate.ID != "androidqf-apk-signatures" {
			continue
		}
		if check != nil {
			return source, nil, errors.New("multiple saved APK signature checks")
		}
		check = candidate
		source.CheckStatus = check.Status
	}
	inventoryEntry, present := entries[apkSignatureArtifact]
	if !present && (check == nil || check.Artifact == "" && check.ArtifactSHA256 == "") {
		return source, nil, nil
	}
	if !present || check == nil || check.Artifact != apkSignatureArtifact || check.ArtifactSHA256 != inventoryEntry.SHA256 {
		return source, nil, errors.New("signed report does not bind the APK signature inventory")
	}

	data, err := opened.ReadVerified(apkSignatureArtifact)
	if err != nil {
		return source, nil, err
	}
	var inventory apkSignatureInventory
	if json.Unmarshal(data, &inventory) != nil || inventory.Schema != 1 {
		return source, nil, errors.New("unsupported saved APK signature inventory schema")
	}
	source.Profile, source.InventorySHA256 = inventory.Profile, inventoryEntry.SHA256
	switch source.Profile {
	case modules.APKSignatureProfile:
		if !modules.IsReviewedAPKSignatureRuntime(inventory.Crypto) || inventory.Config.RuntimeVersion() != inventory.Crypto {
			return source, nil, errors.New("unexpected saved APK signature runtime")
		}
		source.InventoryStatus = "AVAILABLE"
	case "APK_SIGNATURE_V2", "APK_SIGNATURE_V2_V3", "APK_SIGNATURE_V2_V3_V31":
		source.InventoryStatus = "LEGACY_PROFILE"
	default:
		return source, nil, errors.New("unsupported saved APK signature profile")
	}
	groups := apkComparisonInventory{}
	seen := map[string]bool{}
	stampsByAPK := map[string]*modules.APKSourceStamp{}
	var attempted int
	chunked := map[string]apkFile{}
	if _, present := entries["apk.inventory.json"]; present {
		capture, err := readAPKCapture(opened, "apk.inventory.json")
		if err != nil {
			return source, nil, err
		}
		for _, file := range capture.Files {
			if file.Large == nil {
				continue
			}
			if _, duplicate := chunked[file.Artifact]; duplicate || file.Parent != "" || file.Size <= 32<<20 {
				return source, nil, errors.New("invalid signed chunked APK reference")
			}
			chunked[file.Artifact] = file
		}
	}
	if _, present := entries["androidqf.import.json"]; present {
		raw, err := opened.ReadVerified("androidqf.import.json")
		if err != nil {
			return source, nil, err
		}
		var imported acquisition.Import
		if len(raw) > acquisition.AndroidQFInventoryBytes || json.Unmarshal(raw, &imported) != nil {
			return source, nil, errors.New("invalid signed AndroidQF APK inventory")
		}
		for _, file := range imported.Files {
			if len(file.Chunks) == 0 {
				continue
			}
			if _, duplicate := chunked[file.Artifact]; duplicate || !imported.Complete || imported.Format != acquisition.FormatAndroidQF || !isImportedAPK(file.Path) || file.Status != "PRESERVED" || file.Size <= 32<<20 || file.Size > acquisition.AndroidQFFolderLimit {
				return source, nil, errors.New("invalid saved chunked APK reference")
			}
			chunked[file.Artifact] = apkFile{Artifact: file.Artifact, SHA256: file.SHA256, Size: int(file.Size),
				Large: &largeAPKPayload{Chunks: file.Chunks, TransportBytes: file.Size, ReceiptSHA256: file.ReceiptSHA256}}
		}
	}
	for _, batch := range inventory.Batches {
		attempted += len(batch.Rows)
		if len(batch.Rows) > 64 || attempted > maxAPKFiles {
			return source, nil, errors.New("saved APK signature batch exceeds original analysis budget")
		}
	}
	for i, batch := range append(inventory.Batches, apkSignatureBatch{Rows: inventory.Skipped}) {
		for _, row := range batch.Rows {
			if err := ctx.Err(); err != nil {
				return source, nil, err
			}
			entry, found := entries[row.Artifact]
			file, large := chunked[row.Artifact]
			bindsOriginal := row.SHA256 == entry.SHA256
			if large {
				bindsOriginal = row.SHA256 == file.SHA256 && entry.SHA256 == file.Large.ReceiptSHA256
			}
			if !found || row.Artifact == apkSignatureArtifact || row.Artifact == "report.json" || row.Artifact == "audit.jsonl" ||
				!bindsOriginal || seen[row.Artifact] {
				return source, nil, errors.New("APK signature row does not uniquely bind a preserved original")
			}
			seen[row.Artifact] = true
			source.Preserved++
			if i == len(inventory.Batches) && (row.Status != "NOT_RUN" || row.Manifest != nil) {
				return source, nil, errors.New("skipped APK row asserted a verification result")
			}
			if source.InventoryStatus != "AVAILABLE" || row.Manifest == nil || row.Manifest.Status != "READ" {
				continue
			}
			if !row.HasAuthenticatedManifest() {
				return source, nil, errors.New("saved APK row asserted an unauthenticated manifest")
			}
			if err := row.ValidateSavedSigners(); err != nil {
				return source, nil, fmt.Errorf("invalid saved APK signing result: %w", err)
			}
			input := apkSignatureInput{name: row.Artifact, hash: row.SHA256, size: int64(entry.Size)}
			if large {
				input.size = int64(file.Size)
				input.large = file.Large
			}
			if err := copyAPKSignatureSource(ctx, opened, input, io.Discard); err != nil {
				return source, nil, err
			}
			original := authenticatedAPK{manifest: *row.Manifest, signers: verifiedAPKSigners(row)}
			ref := APKVersionEvidence{Artifact: row.Artifact, SHA256: row.SHA256, ManifestSHA256: row.Manifest.SHA256,
				ManifestSDK: row.Manifest.SDK, signers: original.signers, stamp: row.SourceStamp}
			if previous, exists := originals[row.SHA256]; exists {
				if !sameAPKManifest(previous.manifest, original.manifest) ||
					!previous.signers.covers(original.signers) && !original.signers.covers(previous.signers) {
					return source, nil, errors.New("conflicting authenticated metadata for identical APK bytes")
				}
				if previous.signers.covers(original.signers) {
					original.signers = previous.signers
				}
				if original.manifest.SDK == nil {
					original.manifest.SDK = previous.manifest.SDK
				}
			}
			originals[row.SHA256] = original
			if previous, exists := stampsByAPK[row.SHA256]; exists && !reflect.DeepEqual(previous, row.SourceStamp) {
				return source, nil, errors.New("conflicting source stamp results for identical APK bytes in one case")
			}
			stampsByAPK[row.SHA256] = row.SourceStamp
			source.Authenticated++
			key := apkPackageSplit{row.Manifest.Package, row.Manifest.Split}
			if !row.Manifest.VersionUnresolved && row.Manifest.VersionCode != nil {
				ref.longVersion = uint64(*row.Manifest.VersionCode)
				if major := row.Manifest.VersionCodeMajor; major != nil {
					ref.longVersion |= uint64(*major) << 32
				}
				ref.LongVersionCode = strconv.FormatUint(ref.longVersion, 10)
			}
			groups[key] = append(groups[key], ref)
		}
	}
	for key, refs := range groups {
		slices.SortFunc(refs, func(a, b APKVersionEvidence) int {
			if order := cmp.Compare(a.SHA256, b.SHA256); order != 0 {
				return order
			}
			if (a.ManifestSDK == nil) != (b.ManifestSDK == nil) {
				if a.ManifestSDK != nil {
					return -1
				}
				return 1
			}
			return cmp.Compare(a.Artifact, b.Artifact)
		})
		groups[key] = slices.CompactFunc(refs, func(a, b APKVersionEvidence) bool { return a.SHA256 == b.SHA256 })
	}
	return source, groups, nil
}

func sameAPKManifest(a, b modules.APKManifest) bool {
	sameCode := func(x, y *uint32) bool {
		return x == nil && y == nil || x != nil && y != nil && *x == *y
	}
	return a.SHA256 == b.SHA256 && a.Package == b.Package && a.Split == b.Split &&
		a.VersionUnresolved == b.VersionUnresolved && sameCode(a.VersionCode, b.VersionCode) &&
		sameCode(a.VersionCodeMajor, b.VersionCodeMajor) && (a.SDK == nil || b.SDK == nil || reflect.DeepEqual(a.SDK, b.SDK))
}

func classifyAPKComparison(a, b []APKVersionEvidence) string {
	switch {
	case len(a) > 1 || len(b) > 1:
		return "AMBIGUOUS"
	case len(a) == 0:
		return "COMPARISON_ONLY"
	case len(b) == 0:
		return "BASELINE_ONLY"
	case a[0].SHA256 == b[0].SHA256:
		return "UNCHANGED"
	case a[0].LongVersionCode == "" || b[0].LongVersionCode == "":
		return "VERSION_UNKNOWN"
	case a[0].longVersion < b[0].longVersion:
		return "VERSION_INCREASED"
	case a[0].longVersion > b[0].longVersion:
		return "VERSION_DECREASED"
	default:
		return "SAME_VERSION_DIFFERENT_BYTES"
	}
}
