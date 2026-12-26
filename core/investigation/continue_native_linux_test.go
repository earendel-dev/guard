//go:build linux

package investigation

import (
	"encoding/json"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
	"path/filepath"
	"testing"
	"time"
)

func resumeFixture(t *testing.T, c Config, pending, badDigest bool) (string, string) {
	t.Helper()
	v, e := vault.New(c.EvidenceRoot, c.KeyRoot)
	if e != nil {
		t.Fatal(e)
	}
	log, e := v.NewAuditLog()
	if e != nil {
		t.Fatal(e)
	}
	defer log.Close()
	if e = log.Append("analysis", "files", "STARTED"); e != nil {
		t.Fatal(e)
	}
	put := func(name string, b []byte) {
		t.Helper()
		if e := v.Put(name, b); e != nil {
			t.Fatal(e)
		}
	}
	inventory := apkCapture{Schema: apkCaptureSchema, Complete: true}
	result := engines.CapturedResult{Kind: "clamav", Status: "PARTIAL"}
	for i, name := range []string{"one.apk", "two.apk", "three.dex"} {
		data := []byte("sample-" + name)
		put(name, data)
		digest := v.Entries[i].SHA256
		inventory.Files = append(inventory.Files, apkFile{Artifact: name, Size: len(data), SHA256: digest})
		if i == 2 {
			continue
		}
		if badDigest && i == 0 {
			digest = "unrelated"
		}
		result.Artifacts = append(result.Artifacts, engines.ArtifactScan{Artifact: name, SHA256: digest, Status: []string{"COMPLETED", "PARTIAL"}[i]})
	}
	b, _ := json.Marshal(inventory)
	put("apk.inventory.json", b)
	inventoryDigest := v.Entries[len(v.Entries)-1].SHA256
	if e = saveScanPlan(v, scanPlanRecord{}); e != nil {
		t.Fatal(e)
	}
	b, _ = json.Marshal(result)
	put("native.clamav.0000.json", b)
	if !pending {
		r := &model.Report{Schema: 1, CaseID: v.ID, Started: time.Now().UTC(), Host: map[string]any{}, Device: map[string]string{}, Checks: []model.Check{
			{ID: "apk-acquisition", Status: "COMPLETED", Artifact: "apk.inventory.json", ArtifactSHA256: inventoryDigest},
			{ID: "clamav", Tool: "clamav", Status: "PARTIAL", ClamAVTiming: "STANDARD", Scanner: &model.ScannerCoverage{Eligible: 3, Completed: 1, Limited: 1, Unprocessed: 1}},
		}, Findings: []model.Finding{}}
		if e = finalizeCase(v, r, log, filepath.Join(v.Root, "audit.pending"), "fixture"); e != nil {
			t.Fatal(e)
		}
	}
	return v.Root, filepath.Join(c.KeyRoot, v.ID+".key")
}

func TestContinueNative(t *testing.T) {
	c := syntheticDEXScanConfig(t, t.TempDir())
	s := New(c)
	ctx := t.Context()
	root, key := resumeFixture(t, c, false, false)
	pending, k2 := resumeFixture(t, c, true, false)
	if _, e := loadScanSource(ctx, pending, key); e == nil {
		t.Fatal("wrong key accepted")
	}
	before, e := loadScanSource(ctx, root, key)
	if e != nil {
		t.Fatal(e)
	}
	path, e := s.ContinueNative(ctx, root, key, "", "", true)
	if e != nil {
		t.Fatal(e)
	}
	next := filepath.Join(c.KeyRoot, filepath.Base(path)+".key")
	src, e := loadScanSource(ctx, path, next)
	if e != nil {
		t.Fatal(e)
	}
	id := "retry.clamav.inventory.json"
	if view, e := s.ScannerFiles(ctx, src.v.ID, "retry-clamav", id); e != nil || len(view.Files) != 2 {
		t.Fatal("signed selection", e)
	}
	if _, e := s.ScannerFiles(ctx, src.v.ID, "retry-yara", id); e == nil {
		t.Fatal("unrelated index accepted")
	}
	if view, e := readScannerFiles(ctx, src.v, id, src.entries[id].SHA256); e != nil || len(view) != 2 {
		t.Fatal("retry details", e)
	}
	if len(src.checkpoint.Targets) != 1 || len(src.checkpoint.Targets["clamav"]) != 2 {
		t.Fatal(src.checkpoint)
	}
	if p, e := s.ContinueNative(ctx, root, key, path, next, true); e != nil || p != "" {
		t.Fatal("completed rows rerun", p, e)
	}
	if _, e := s.ContinueNative(ctx, pending, k2, path, next, true); e == nil {
		t.Fatal("unrelated continuation accepted")
	}
	after, e := loadScanSource(ctx, root, key)
	if e != nil || before.token != after.token {
		t.Fatal("modified original", e)
	}
	if p, e := s.ContinueNative(ctx, pending, k2, "", "", false); e != nil || p == "" {
		t.Fatal("interrupted scan", e)
	}
	bad, k := resumeFixture(t, c, false, true)
	if _, e := s.ContinueNative(ctx, bad, k, "", "", true); e == nil {
		t.Fatal("unbound receipt accepted")
	}
}

func TestLegacySignerComparison(t *testing.T) {
	a := process.LegacyLeaf{SHA256: "1234567890123456789012345678901234567890123456789012345678901234"}
	b := process.LegacyLeaf{SHA256: "2234567890123456789012345678901234567890123456789012345678901234"}
	if compareLegacySigners([]process.LegacyLeaf{a, b}, []process.LegacyLeaf{b, a}) != "SAME_SIGNERS" || compareLegacySigners([]process.LegacyLeaf{a}, []process.LegacyLeaf{b}) != "SIGNER_MISMATCH" || compareLegacySigners(nil, nil) != "INCOMPLETE" {
		t.Fatal("legacy signer identity")
	}
}
