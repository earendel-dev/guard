//go:build linux && amd64

package investigation

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

func TestSamsungBackupLargerThanSealedArchiveProfile(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "backup")
	if err := os.Mkdir(input, 0700); err != nil {
		t.Fatal(err)
	}
	const files = 5
	const size = 32 << 20
	for i := range files {
		name := filepath.Join(input, fmt.Sprintf("%02d.bin", i))
		file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		err = file.Truncate(size)
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			t.Fatalf("create fixture: %v, %v", err, closeErr)
		}
	}
	c := Config{EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	r, folder, err := ImportSamsungBackup(t.Context(), c, input, true)
	if err != nil {
		t.Fatal(err)
	}
	if saved := r.Acquisition.Saved; !saved.Complete || saved.PreservedBytes != files*size || saved.PreservedFiles != files {
		t.Fatalf("wrong Samsung coverage: %+v", saved)
	}
	if err := os.Rename(input, input+"-moved"); err != nil {
		t.Fatal(err)
	}
	replay, _, err := Reanalyze(t.Context(), c, folder, filepath.Join(c.KeyRoot, r.CaseID+".key"))
	if err != nil || replay.Conclusion != "INCONCLUSIVE" {
		t.Fatalf("large Samsung backup replay failed: %v", err)
	}
}

func TestSamsungBackupPreservesAndReplaysWithoutInventingMVTCoverage(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "backup")
	if err := os.Mkdir(input, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(input, "fixture.apk"), fixtureAPK(), 0600); err != nil {
		t.Fatal(err)
	}
	c := Config{ADB: "MUST_NOT_RUN", EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	if _, _, err := ImportSamsungBackup(t.Context(), c, input, false); err == nil {
		t.Fatal("accepted import without owner consent")
	}
	r, folder, err := ImportSamsungBackup(t.Context(), c, input, true)
	if err != nil {
		t.Fatal(err)
	}
	checkStatus := func(report *model.Report, id string) string {
		for _, check := range report.Checks {
			if check.ID == id {
				return check.Status
			}
		}
		return ""
	}
	if r.Conclusion != "INCONCLUSIVE" || checkStatus(r, "mvt") != "NOT_AVAILABLE" || checkStatus(r, "samsung-dex-derivation") != "COMPLETED" || checkStatus(r, "samsung-apk-dex-ioc") != "NOT_AVAILABLE" {
		t.Fatal("Samsung analysis scope was overstated")
	}
	key := filepath.Join(c.KeyRoot, r.CaseID+".key")
	opened, err := vault.Open(folder, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opened.ReadVerified("samsung.import.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := opened.ReadVerified("samsung.dex.json"); err != nil {
		t.Fatal(err)
	}
	dex, err := opened.ReadVerified("samsung.dex.0000.000.dex")
	if err != nil || string(dex) != "dex\n035\x00GUARD_SYNTHETIC_DEX" {
		t.Fatalf("wrong DEX bytes: %v", err)
	}
	if err := os.Rename(input, input+"-moved"); err != nil {
		t.Fatal(err)
	}
	replay, _, err := Reanalyze(t.Context(), c, folder, key)
	if err != nil || checkStatus(replay, "mvt") != "NOT_AVAILABLE" || checkStatus(replay, "samsung-dex-derivation") != "COMPLETED" {
		t.Fatalf("Samsung case replay failed: %v", err)
	}
}

func TestDeletePhoneBackupUsingLeavesSourceAndOtherCases(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "backup")
	if err := os.Mkdir(input, 0700); err != nil {
		t.Fatal(err)
	}
	original := filepath.Join(input, "fixture.apk")
	if err := os.WriteFile(original, fixtureAPK(), 0600); err != nil {
		t.Fatal(err)
	}
	c := Config{EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	s := New(c)
	firstPath, err := s.ImportSamsungBackup(t.Context(), input, true)
	if err != nil {
		t.Fatal(err)
	}
	secondPath, err := s.ImportSamsungBackup(t.Context(), input, true)
	if err != nil {
		t.Fatal(err)
	}
	first, second := filepath.Base(firstPath), filepath.Base(secondPath)
	confirmed := func() (bool, error) { return true, nil }
	if deleted, err := s.DeletePhoneBackupUsing(t.Context(), first, confirmed); err == nil || deleted {
		t.Fatal("deleted a case other than the selected one")
	}
	cancel := func() (bool, error) { return false, nil }
	if deleted, err := s.DeletePhoneBackupUsing(t.Context(), second, cancel); err != nil || deleted {
		t.Fatalf("cancelled deletion: %v, %v", deleted, err)
	}
	key := filepath.Join(c.KeyRoot, second+".key")
	if _, err := vault.Open(filepath.Join(c.EvidenceRoot, second), key); err != nil {
		t.Fatal(err)
	}
	if deleted, err := s.DeletePhoneBackupUsing(t.Context(), second, confirmed); err != nil || !deleted {
		t.Fatalf("delete selected copy: %v, %v", deleted, err)
	}
	for _, path := range []string{key, filepath.Join(c.EvidenceRoot, second)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("deleted case retained local storage")
		}
	}
	if _, err := vault.Open(filepath.Join(c.EvidenceRoot, first), filepath.Join(c.KeyRoot, first+".key")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(original); err != nil || string(data) != string(fixtureAPK()) {
		t.Fatalf("source backup changed: %v", err)
	}
}
