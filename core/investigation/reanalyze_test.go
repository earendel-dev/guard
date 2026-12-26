package investigation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

func TestCancelledReanalysisPreservesVerifiedSourceMapping(t *testing.T) {
	root := t.TempDir()
	keys := filepath.Join(root, "original-keys")
	source, err := vault.New(filepath.Join(root, "original"), keys)
	if err != nil {
		t.Fatal(err)
	}
	sourceReport, err := json.Marshal(model.Report{Schema: 1, CaseID: source.ID, Conclusion: "INCONCLUSIVE"})
	if err != nil {
		t.Fatal(err)
	}
	originals := map[string][]byte{"first.bin": []byte{0, 255, 17}, "report.json": sourceReport}
	for name, data := range originals {
		if err := source.Put(name, data); err != nil {
			t.Fatal(err)
		}
	}
	manifest, err := source.Finalize()
	if err != nil {
		t.Fatal(err)
	}
	sourceKey := filepath.Join(keys, source.ID+".key")
	for _, tc := range []struct {
		name, after, provenance, sourceCoverage string
		count                                   int
	}{
		{"during-preservation", "source.0000.bin.sealed", "source.interrupted.provenance.json", "PARTIAL", 1},
		{"after-preservation", "source.provenance.json.sealed", "source.provenance.json", "COMPLETED", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Config{EvidenceRoot: filepath.Join(root, tc.name, "cases"), KeyRoot: filepath.Join(root, tc.name, "keys"), ADB: "MUST_NEVER_RUN"}
			r, path, err := runGuardedOffline(t.Context(), c, "OFFLINE_REANALYSIS", func(ctx context.Context) (*model.Report, string, error) {
				ctx, cancel := context.WithCancel(ctx)
				defer cancel()
				return reanalyze(cancelAfterCaseArtifact{Context: ctx, cancel: cancel, pattern: filepath.Join(c.EvidenceRoot, "*", tc.after)}, c, source.Root, sourceKey)
			}, source.Root)
			if !errors.Is(err, context.Canceled) || r == nil || r.Conclusion != "INCONCLUSIVE" || len(r.Findings) != 0 {
				t.Fatalf("cancellation did not retain an inconclusive derivative: %+v, %v", r, err)
			}
			opened, err := vault.Open(path, filepath.Join(c.KeyRoot, r.CaseID+".key"))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := opened.ReadVerified(tc.provenance)
			var provenance struct {
				SourceID string            `json:"source_case_id"`
				Mapping  map[string]string `json:"artifact_mapping"`
				Complete bool              `json:"complete_source_preserved"`
			}
			if err != nil || json.Unmarshal(raw, &provenance) != nil || provenance.SourceID != source.ID || len(provenance.Mapping) != tc.count ||
				(tc.count == 1 && provenance.Complete) {
				t.Fatalf("wrong verified provenance: %+v, %v", provenance, err)
			}
			for original, copied := range provenance.Mapping {
				raw, err := opened.ReadVerified(copied)
				if err != nil || !bytes.Equal(raw, originals[original]) {
					t.Fatal("preserved derivative content differs from original", err)
				}
			}
			savedReport, err := opened.ReadVerified("report.json")
			var signed model.Report
			if err != nil || json.Unmarshal(savedReport, &signed) != nil {
				t.Fatal("signed derivative report unavailable", err)
			}
			statuses := make(map[string]string)
			for _, check := range signed.Checks {
				statuses[check.ID] = check.Status
				if check.ID == "source-case-integrity" && (check.Artifact != tc.provenance || check.ArtifactSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw))) {
					t.Fatal("signed coverage does not identify the exact provenance artifact")
				}
			}
			if statuses["source-case-integrity"] != tc.sourceCoverage || statuses["offline-interruption"] != "PARTIAL" {
				t.Fatal("source and cancellation coverage disagree", statuses)
			}
			if err = vault.Export(path, filepath.Join(root, tc.name, "partial.zip")); err != nil {
				t.Fatal(err)
			}
		})
	}
	after, err := vault.Verify(source.Root)
	if err != nil || after.Signature != manifest.Signature {
		t.Fatal("the signed original changed", err)
	}
}

// TestOfflineReanalysisPreservesCompleteSource includes unrelated binary evidence and a failed read.
func TestOfflineReanalysisPreservesCompleteSource(t *testing.T) {
	root := t.TempDir()
	source, err := vault.New(filepath.Join(root, "original"), filepath.Join(root, "original-keys"))
	if err != nil {
		t.Fatal(err)
	}
	report, _ := json.Marshal(model.Report{Schema: 1, CaseID: source.ID, Conclusion: "NO_KNOWN_INDICATORS_WITHIN_SCOPE", Checks: []model.Check{
		{ID: "packages", Artifact: "packages.txt", Status: "COMPLETED"},
		{ID: "vpn", Artifact: "vpn.txt", Status: "FAILED"},
		{ID: "network", Artifact: "network.txt", Status: "COMPLETED"},
		{ID: "permissions", Artifact: "permissions.txt", Status: "COMPLETED", ArtifactSHA256: "0000000000000000000000000000000000000000000000000000000000000000"},
	}})
	input := map[string][]byte{
		"report.json": report, "packages.txt": []byte("package:com.example\n"), "vpn.txt": []byte("failed partial output"),
		"network.txt": []byte(" \r\n"), "permissions.txt": []byte("Packages:\n Package [com.example] (1):\n  installerPackageName=com.store\n"),
		"unrelated.bin": {0, 255, 128, 1},
	}
	for name, data := range input {
		if err = source.Put(name, data); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = source.Finalize(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(source.Root, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	c := Config{ADB: "MUST_NOT_BE_EXECUTED", PostureScript: "MUST_NOT_EXECUTE_WITHOUT_SANDBOX", EvidenceRoot: filepath.Join(root, "derivatives"), KeyRoot: filepath.Join(root, "new-keys")}
	for _, dest := range []string{source.Root, filepath.Join(source.Root, "nested")} {
		bad := c
		bad.EvidenceRoot = dest
		if _, _, err = Reanalyze(context.Background(), bad, source.Root, filepath.Join(root, "original-keys", source.ID+".key")); err == nil {
			t.Fatal("derivative output inside source permitted")
		}
		bad = c
		bad.KeyRoot = dest
		if _, _, err = Reanalyze(context.Background(), bad, source.Root, filepath.Join(root, "original-keys", source.ID+".key")); err == nil {
			t.Fatal("new keys inside source permitted")
		}
	}
	service := New(c)
	path, err := service.ReplayCase(context.Background(), source.Root, filepath.Join(root, "original-keys", source.ID+".key"))
	r := service.latest
	if err != nil {
		t.Fatal(err)
	}
	if service.State()["running"] != false || service.State()["progress"] != "FINISHED" {
		t.Fatal("offline service did not release session")
	}
	if r.CaseID == source.ID || r.Conclusion != "INCONCLUSIVE" || len(r.Findings) != 0 {
		t.Fatal("inherited source conclusion or identity", r)
	}
	postureBlocked, digestConflictReported := false, false
	for _, check := range r.Checks {
		if check.ID == "android-posture" && check.Status == "BLOCKED" {
			postureBlocked = true
		}
		if check.ID == "permissions" && check.Status == "INCONCLUSIVE" && check.Artifact != "permissions.txt" && check.ArtifactSHA256 != "" {
			digestConflictReported = true
		}
	}
	if !postureBlocked {
		t.Fatal("reanalysis did not record the sandbox requirement")
	}
	if !digestConflictReported {
		t.Fatal("reanalysis did not report the historical digest conflict")
	}
	derived, err := vault.Open(path, filepath.Join(c.KeyRoot, r.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	provenance, err := derived.Read("source.provenance.json")
	requireHealthyOfflineIntegrity(t, derived)
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Mapping map[string]string `json:"artifact_mapping"`
	}
	if err = json.Unmarshal(provenance, &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Mapping) != len(input) {
		t.Fatal("incomplete preserved source inventory")
	}
	for name, data := range input {
		copied, err := derived.Read(p.Mapping[name])
		if err != nil || !bytes.Equal(copied, data) {
			t.Fatal("source artifact omitted or changed", name, err)
		}
	}
	if _, err = derived.Read("vpn.txt"); err == nil {
		t.Fatal("failed source read promoted to eligible scan input")
	}
	if _, err = derived.Read("network.txt"); err == nil {
		t.Fatal("empty source read reported completed by an older case became eligible scan input")
	}
	if _, err = derived.Read("permissions.txt"); err == nil {
		t.Fatal("historical read with a conflicting report digest became eligible scan input")
	}
	if err = vault.Export(path, filepath.Join(root, "complete.zip")); err != nil {
		t.Fatal(err)
	}
	if _, err = service.OpenSavedCase(context.Background(), path, filepath.Join(c.KeyRoot, r.CaseID+".key")); err != nil {
		t.Fatal("derivative with unavailable device metadata could not be reopened", err)
	}
	second, secondPath, e := Reanalyze(context.Background(), c, path, filepath.Join(c.KeyRoot, r.CaseID+".key"))
	if e != nil {
		t.Fatal(e)
	}
	secondVault, e := vault.Open(secondPath, filepath.Join(c.KeyRoot, second.CaseID+".key"))
	if e != nil {
		t.Fatal(e)
	}
	secondPackages, e := secondVault.Read("packages.txt")
	if e != nil || !bytes.Equal(secondPackages, input["packages.txt"]) {
		t.Fatal("repeated analysis lost historical acquisition eligibility", e)
	}
	after, _ := os.ReadFile(filepath.Join(source.Root, "manifest.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("original case changed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err = Reanalyze(ctx, c, source.Root, filepath.Join(root, "original-keys", source.ID+".key")); err == nil {
		t.Fatal("cancelled offline run accepted")
	}
	sealed := filepath.Join(source.Root, "packages.txt.sealed")
	data, _ := os.ReadFile(sealed)
	data[len(data)-1] ^= 1
	os.WriteFile(sealed, data, 0600)
	if _, _, err = Reanalyze(context.Background(), c, source.Root, filepath.Join(root, "original-keys", source.ID+".key")); err == nil {
		t.Fatal("tampered original accepted")
	}
}
