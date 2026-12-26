package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

type apkComparisonFixture struct {
	name, content, pkg, split string
	code, major               *uint32
	unresolved                bool
}

func makeAPKComparisonCase(t *testing.T, profile string, files []apkComparisonFixture, change func(*model.Check, *apkSignatureInventory)) (*vault.Vault, string) {
	t.Helper()
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	v, err := vault.New(filepath.Join(root, "cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string, data []byte) {
		t.Helper()
		if err := v.Put(name, data); err != nil {
			t.Fatal(err)
		}
	}
	encode := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	logPath := filepath.Join(root, "fixture.pending")
	log, err := audit.New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Append("analysis", "package-signatures", "PARTIAL"); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	put("audit.jsonl", data)
	inventory := apkSignatureInventory{Schema: 1, Profile: profile, Crypto: modules.APKSignatureRuntime}
	var batch apkSignatureBatch
	for _, file := range files {
		bytes := []byte(file.content)
		put(file.name, bytes)
		row := modules.APKSignatureResult{
			Artifact: file.name, SHA256: fmt.Sprintf("%x", sha256.Sum256(bytes)), Status: "NOT_RUN",
		}
		if file.pkg == "" {
			inventory.Skipped = append(inventory.Skipped, row)
			continue
		}
		row.Status, row.Reason = "VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH"
		row.V2Signers = []modules.APKV2Signer{{CertificateSHA256: strings.Repeat("e", 64), Algorithms: []uint16{0x103}}}
		if profile == modules.APKSignatureProfile {
			row.Manifest = &modules.APKManifest{
				Status: "READ", Reason: "BINARY_MANIFEST_ROOT_READ",
				Package: file.pkg, Split: file.split, VersionCode: file.code, VersionCodeMajor: file.major,
				VersionUnresolved: file.unresolved, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("manifest:"+file.content))),
			}
		}
		batch.Rows = append(batch.Rows, row)
	}
	inventory.Batches = []apkSignatureBatch{batch}
	check := model.Check{ID: "package-signatures", Status: "BLOCKED"}
	if profile != "" {
		check.Status = "PARTIAL"
		check.Artifact = apkSignatureArtifact
		encoded := encode(inventory)
		check.ArtifactSHA256 = fmt.Sprintf("%x", sha256.Sum256(encoded))
		if change != nil {
			previous := check.ArtifactSHA256
			change(&check, &inventory)
			encoded = encode(inventory)
			if check.ArtifactSHA256 == previous {
				check.ArtifactSHA256 = fmt.Sprintf("%x", sha256.Sum256(encoded))
			}
		}
		put(apkSignatureArtifact, encoded)
	}
	report := model.Report{Schema: 1, CaseID: v.ID, Device: map[string]string{}, Host: map[string]any{}, Checks: []model.Check{check}, Findings: []model.Finding{}}
	put("report.json", encode(report))
	if _, err := v.Finalize(); err != nil {
		t.Fatal(err)
	}
	return v, filepath.Join(keys, v.ID+".key")
}

func TestCompareAPKVersions(t *testing.T) {
	one, two, large := uint32(1), uint32(2), uint32(0x7fffffff)
	left, leftKey := makeAPKComparisonCase(t, modules.APKSignatureProfile, []apkComparisonFixture{
		{"a.apk", "a1", "org.up", "", &large, nil, false},
		{"left.apk", "x", "org.up", "config.en", &one, nil, false},
		{"b.apk", "b2", "org.down", "", &two, nil, false},
		{"c.apk", "c", "org.equal", "", nil, nil, true},
		{"duplicate.apk", "c", "org.equal", "", nil, nil, true},
		{"d.apk", "d1", "org.changed", "", &one, nil, false},
		{"e.apk", "e1", "org.unknown", "", &one, &one, true},
		{"f.apk", "f1", "org.ambiguous", "", &one, nil, false},
		{"g.apk", "f2", "org.ambiguous", "", &two, nil, false},
		{"skip.apk", "skip", "", "", nil, nil, false},
	}, nil)
	right, rightKey := makeAPKComparisonCase(t, modules.APKSignatureProfile, []apkComparisonFixture{
		{"different-name.apk", "a2", "org.up", "", &one, &large, false},
		{"right.apk", "y", "org.up", "config.fa", &one, nil, false},
		{"b.apk", "b1", "org.down", "", &one, nil, false},
		{"copy.apk", "c", "org.equal", "", nil, nil, true},
		{"d.apk", "d2", "org.changed", "", &one, nil, false},
		{"e.apk", "e2", "org.unknown", "", &two, nil, false},
		{"f.apk", "f2", "org.ambiguous", "", &two, nil, false},
	}, func(_ *model.Check, inventory *apkSignatureInventory) {
		inventory.Crypto = modules.APKSignatureCryptography51
		inventory.Config.CryptographyVersion = inventory.Crypto
	})
	service := New(Config{})
	if _, err := service.OpenSavedCase(t.Context(), left.Root, leftKey); err != nil {
		t.Fatal(err)
	}
	service.tamperBlocked = true
	report, sig := service.latest, service.savedSignature
	result, err := service.CompareAPKVersions(t.Context(), left.Root, leftKey, right.Root, rightKey, true)
	if err != nil {
		t.Fatal(err)
	}
	if service.latest != report || service.savedSignature != sig || !service.tamperBlocked || service.updating ||
		service.progress != "RUNTIME_REVIEW_REQUIRED" {
		t.Fatal("comparison changed the current case, trust latch or active operation")
	}
	if result.Baseline.CaseID != left.ID || result.Comparison.CaseID != right.ID ||
		result.Baseline.Authenticated != 9 || result.Baseline.Preserved != 10 ||
		result.Comparison.Authenticated != 7 || len(result.Baseline.InventorySHA256) != 64 {
		t.Fatalf("source coverage is wrong: %+v %+v", result.Baseline, result.Comparison)
	}
	want := []string{
		"org.ambiguous//AMBIGUOUS", "org.changed//SAME_VERSION_DIFFERENT_BYTES", "org.down//VERSION_DECREASED",
		"org.equal//UNCHANGED", "org.unknown//VERSION_UNKNOWN", "org.up//VERSION_INCREASED",
		"org.up/config.en/BASELINE_ONLY", "org.up/config.fa/COMPARISON_ONLY",
	}
	if len(result.Rows) != len(want) {
		t.Fatalf("wrong number of rows: %+v", result.Rows)
	}
	for i, row := range result.Rows {
		if row.Package+"/"+row.Split+"/"+row.Status != want[i] {
			t.Fatalf("row %d = %+v, want %s", i, row, want[i])
		}
	}
	if len(result.Rows[0].Baseline) != 2 || len(result.Rows[3].Baseline) != 1 ||
		result.Rows[3].Baseline[0].Artifact != "c.apk" || result.Rows[3].Baseline[0].LongVersionCode != "" ||
		result.Rows[5].Comparison[0].LongVersionCode != "9223372032559808513" {
		t.Fatalf("ambiguity, deduplication or numeric precision lost: %+v", result.Rows)
	}
	if len(result.Rows[0].Signing) != 0 || len(result.Rows[6].Signing) != 0 {
		t.Fatal("ambiguous or unpaired APK yielded a signing comparison")
	}
	if signing := result.Rows[5].Signing; len(signing) != 1 || signing[0].Status != "SAME_SIGNERS" ||
		signing[0].MinSDK != 24 || signing[0].MaxSDK != apkMaxSDK || signing[0].Comparison.Scheme != "v2" {
		t.Fatalf("wrong signing comparison across reviewed cryptography runtimes: %+v", signing)
	}
	for _, source := range []*vault.Vault{left, right} {
		manifest, err := vault.Verify(source.Root)
		if err != nil || manifest.Signature != source.ManifestSignature() {
			t.Fatalf("source changed during comparison: %v", err)
		}
	}
}

func TestCompareAPKVersionsRecordsManifestSDKCoverage(t *testing.T) {
	minimum, other := uint32(23), uint32(24)
	file := apkComparisonFixture{"original.apk", "same bytes", "org.example", "", nil, nil, false}
	files := []apkComparisonFixture{file}
	withSDK := func(level *uint32) func(*model.Check, *apkSignatureInventory) {
		return func(_ *model.Check, inv *apkSignatureInventory) {
			inv.Batches[0].Rows[0].Manifest.SDK = &modules.APKManifestSDK{
				Status: "READ", Reason: "USES_SDK_LITERALS_READ", MinSDK: level,
			}
		}
	}
	old, oldKey := makeAPKComparisonCase(t, modules.APKSignatureProfile, files, nil)
	current, currentKey := makeAPKComparisonCase(t, modules.APKSignatureProfile, files, withSDK(&minimum))
	result, err := CompareAPKVersions(t.Context(), old.Root, oldKey, current.Root, currentKey, true)
	if err != nil || len(result.Rows) != 1 {
		t.Fatalf("historical case failed to compare with current coverage: %+v, %v", result, err)
	}
	row := result.Rows[0]
	if row.Status != "UNCHANGED" || row.Baseline[0].ManifestSDK != nil || row.Comparison[0].ManifestSDK == nil ||
		row.Comparison[0].ManifestSDK.MinSDK == nil || *row.Comparison[0].ManifestSDK.MinSDK != minimum {
		t.Fatalf("wrong separate SDK coverage: %+v", row)
	}
	contradictory, key := makeAPKComparisonCase(t, modules.APKSignatureProfile, files, withSDK(&other))
	if _, err := CompareAPKVersions(t.Context(), current.Root, currentKey, contradictory.Root, key, true); err == nil ||
		!strings.Contains(err.Error(), "conflicting authenticated metadata") {
		t.Fatalf("inconsistent SDK declarations for identical APK accepted: %v", err)
	}
}

func TestCompareAPKVersionsRejectsInvalidEvidence(t *testing.T) {
	one, two := uint32(1), uint32(2)
	files := []apkComparisonFixture{{"orig.apk", "bytes", "org.test", "", &one, nil, false}}
	left, leftKey := makeAPKComparisonCase(t, modules.APKSignatureProfile, files, nil)
	compare := func(right, key string) (APKVersionComparison, error) {
		return CompareAPKVersions(t.Context(), left.Root, leftKey, right, key, true)
	}
	for _, profile := range []string{"APK_SIGNATURE_V2", "APK_SIGNATURE_V2_V3", "APK_SIGNATURE_V2_V3_V31", ""} {
		right, key := makeAPKComparisonCase(t, profile, files, nil)
		result, err := compare(right.Root, key)
		want := "LEGACY_PROFILE"
		if profile == "" {
			want = "NO_INVENTORY"
		}
		if err != nil || result.Comparison.InventoryStatus != want || result.Comparison.Authenticated != 0 ||
			len(result.Rows) != 1 || result.Rows[0].Status != "BASELINE_ONLY" {
			t.Fatalf("historical coverage %q: %+v, %v", profile, result, err)
		}
	}
	for name, corrupt := range map[string]func(*model.Check, *apkSignatureInventory){
		"report digest": func(c *model.Check, _ *apkSignatureInventory) { c.ArtifactSHA256 = strings.Repeat("0", 64) },
		"original digest": func(_ *model.Check, inv *apkSignatureInventory) {
			inv.Batches[0].Rows[0].SHA256 = strings.Repeat("0", 64)
		},
		"missing original": func(_ *model.Check, inv *apkSignatureInventory) {
			inv.Batches[0].Rows[0].Artifact = "missing.apk"
		},
		"duplicate original": func(_ *model.Check, inv *apkSignatureInventory) {
			inv.Batches[0].Rows = append(inv.Batches[0].Rows, inv.Batches[0].Rows[0])
		},
		"unverified manifest": func(_ *model.Check, inv *apkSignatureInventory) {
			inv.Batches[0].Rows[0].Status = "INVALID"
		},
		"same bytes with conflicting version": func(_ *model.Check, inv *apkSignatureInventory) {
			inv.Batches[0].Rows[0].Manifest.VersionCode = &two
		},
		"same bytes with conflicting signer": func(_ *model.Check, inv *apkSignatureInventory) {
			inv.Batches[0].Rows[0].V2Signers[0].CertificateSHA256 = strings.Repeat("d", 64)
		},
		"verified row missing signer": func(_ *model.Check, inv *apkSignatureInventory) {
			inv.Batches[0].Rows[0].V2Signers = nil
		},
		"claimed coordination without higher blocks": func(_ *model.Check, inv *apkSignatureInventory) {
			inv.Batches[0].Rows[0].V31Rotation = &modules.APKRotation{Status: "VERIFIED", Reason: "V31_SDK_TARGET_AND_LINEAGE_MATCH"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			right, key := makeAPKComparisonCase(t, modules.APKSignatureProfile, files, corrupt)
			if result, err := compare(right.Root, key); err == nil || result.Schema != 0 {
				t.Fatalf("invalid evidence returned a result: %+v, %v", result, err)
			}
		})
	}
	right, key := makeAPKComparisonCase(t, modules.APKSignatureProfile, files, nil)
	if _, err := compare(left.Root, leftKey); err == nil {
		t.Fatal("comparison of the same case accepted")
	}
	if _, err := compare(right.Root, leftKey); err == nil {
		t.Fatal("comparison case accepted the wrong owner key")
	}
	if _, err := CompareAPKVersions(t.Context(), left.Root, leftKey, right.Root, key, false); err == nil {
		t.Fatal("comparison accepted without explicit authorization")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := CompareAPKVersions(cancelled, left.Root, leftKey, right.Root, key, true); err == nil {
		t.Fatal("cancelled comparison accepted")
	}
	duplicate := files[0]
	duplicate.name = "copy.apk"
	conflicted, conflictKey := makeAPKComparisonCase(t, modules.APKSignatureProfile, append(files, duplicate), func(_ *model.Check, inv *apkSignatureInventory) {
		inv.Batches[0].Rows[0].SourceStamp = &modules.APKSourceStamp{Status: "NOT_PRESENT", Reason: "SOURCE_STAMP_NOT_PRESENT"}
	})
	if _, err := compare(conflicted.Root, conflictKey); err == nil || !strings.Contains(err.Error(), "conflicting source stamp results") {
		t.Fatalf("inconsistent duplicate stamp evidence was accepted: %v", err)
	}
	if err := os.WriteFile(filepath.Join(right.Root, "orig.apk.sealed"), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := compare(right.Root, key); err == nil {
		t.Fatal("modified sealed original accepted")
	}
}

func TestCompareAPKVersionsPreservesHistoricalPreviewCoverage(t *testing.T) {
	files := []apkComparisonFixture{{"orig.apk", "same bytes", "org.test", "", nil, nil, false}}
	base, rotated := strings.Repeat("e", 64), strings.Repeat("b", 64)
	minSDK, previewSDK, upper := uint32(24), uint32(32), uint32(apkMaxSDK)
	makeCase := func(preview bool) (*vault.Vault, string) {
		t.Helper()
		return makeAPKComparisonCase(t, modules.APKSignatureProfile, files, func(_ *model.Check, inventory *apkSignatureInventory) {
			row := &inventory.Batches[0].Rows[0]
			row.HigherSchemeBlocks = []string{"v3", "v3.1"}
			row.V3 = &modules.APKV3Block{Status: "VERIFIED", Reason: "V3_SIGNATURES_AND_CONTENT_MATCH", Signers: []modules.APKV3Signer{{
				APKV2Signer: row.V2Signers[0], MinSDK: &minSDK, MaxSDK: &previewSDK, AdvertisedV31MinSDK: &previewSDK,
			}}}
			if !preview {
				row.V31 = &modules.APKV3Block{Status: "UNSUPPORTED", Reason: "DEVELOPMENT_RELEASE_ROTATION"}
				row.V31Rotation = &modules.APKRotation{Status: "UNSUPPORTED", Reason: "V3_OR_V31_BLOCK_UNVERIFIED"}
				return
			}
			row.V31 = &modules.APKV3Block{Status: "VERIFIED", Reason: "V31_SIGNATURES_AND_CONTENT_MATCH", Signers: []modules.APKV3Signer{{
				APKV2Signer: modules.APKV2Signer{CertificateSHA256: rotated, Algorithms: []uint16{0x103}},
				MinSDK:      &previewSDK, MaxSDK: &upper, TargetsDevelopmentRelease: true,
				Lineage: []modules.APKLineageMember{{CertificateSHA256: base}, {CertificateSHA256: rotated}},
			}}}
			row.V31Rotation = &modules.APKRotation{Status: "VERIFIED", Reason: "V31_DEVELOPMENT_TARGET_AND_LINEAGE_MATCH"}
		})
	}
	left, leftKey := makeCase(false)
	right, rightKey := makeCase(true)
	result, err := CompareAPKVersions(t.Context(), left.Root, leftKey, right.Root, rightKey, true)
	if err != nil || len(result.Rows) != 1 || result.Rows[0].Status != "UNCHANGED" {
		t.Fatalf("old and new verification coverage for the same bytes: %+v, %v", result, err)
	}
	got := result.Rows[0].Signing
	if len(got) != 4 || got[0].Status != "SAME_SIGNERS" || got[1].MaxSDK != previewSDK ||
		got[1].Status != "UNVERIFIED" || got[1].Baseline != nil || got[1].Comparison.Scheme != "v3" ||
		!got[3].Preview || got[3].MinSDK != previewSDK || got[3].Status != "UNVERIFIED" || got[3].Comparison.Scheme != "v3.1" {
		t.Fatalf("retrospective preview comparison filled a historical coverage gap: %+v", got)
	}
}
