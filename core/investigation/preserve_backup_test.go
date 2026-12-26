package investigation

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

func TestIOSBackupFolderPreservationAndRecovery(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	longName := strings.Repeat("a", 101)
	if err := os.MkdirAll(filepath.Join(source, longName), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(source, "empty"), 0700); err != nil {
		t.Fatal(err)
	}
	contents := map[string][]byte{
		"Manifest.db":                      []byte("opaque encrypted member"),
		longName + "/synthetic-backup.bin": []byte("exact member bytes\x00"),
	}
	var size int64
	for name, data := range contents {
		if err := os.WriteFile(filepath.Join(source, filepath.FromSlash(name)), data, 0600); err != nil {
			t.Fatal(err)
		}
		size += int64(len(data))
	}
	var largeSize int64
	if os.Getenv("GUARD_REQUIRE_LARGE_BACKUP") == "1" {
		largeSize = 129 << 20
		large := filepath.Join(source, "large")
		if err := os.WriteFile(large, []byte("folder fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(large, largeSize); err != nil {
			t.Fatal(err)
		}
		size += largeSize
	}
	c := Config{EvidenceRoot: filepath.Join(dir, "cases"), KeyRoot: filepath.Join(dir, "keys")}
	r, casePath, err := PreserveBackup(t.Context(), c, source, vault.IOSBackupFolder, true)
	if err != nil {
		t.Fatal(err)
	}
	expectedCount := len(contents)
	if largeSize > 0 {
		expectedCount++
	}
	saved := r.Acquisition.Saved
	if r.Conclusion != "INCONCLUSIVE" || r.Acquisition.Method != "SAVED_FOLDER_PRESERVATION" || !saved.Complete ||
		saved.PreservedFiles != expectedCount || saved.PreservedBytes != size || saved.OriginalSHA256 != "" ||
		r.Checks[0].ID != "backup-content-analysis" || r.Checks[0].Status != "NOT_RUN" {
		t.Fatalf("wrong preservation scope: %+v, %+v", saved, r.Checks)
	}
	dest := filepath.Join(dir, "restored")
	key := filepath.Join(c.KeyRoot, r.CaseID+".key")
	receipt, err := vault.RestoreBackup(t.Context(), casePath, key, dest, true)
	if err != nil || receipt.Status != "COMPLETE" || receipt.Bytes <= size {
		t.Fatal(receipt, err)
	}
	file, err := os.Open(filepath.Join(dest, "backup-folder.tar"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader := tar.NewReader(file)
	seen := map[string]bool{}
	for {
		h, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil || seen[h.Name] {
			t.Fatal("invalid TAR", err)
		}
		seen[h.Name] = true
		if h.Typeflag == tar.TypeDir && (h.Name == "empty/" || h.Name == longName+"/") {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			t.Fatalf("unexpected member: %+v", h)
		}
		if h.Name == "large" && largeSize > 0 {
			captured := sha256.New()
			n, err := io.Copy(captured, reader)
			if err != nil || n != largeSize {
				t.Fatal("large member lost bytes", err)
			}
			original, err := os.Open(filepath.Join(source, h.Name))
			if err != nil {
				t.Fatal(err)
			}
			expected := sha256.New()
			_, err = io.Copy(expected, original)
			original.Close()
			if err != nil || !bytes.Equal(captured.Sum(nil), expected.Sum(nil)) {
				t.Fatal("large member differs", err)
			}
			continue
		}
		want, ok := contents[h.Name]
		got, err := io.ReadAll(reader)
		if !ok || err != nil || !bytes.Equal(got, want) {
			t.Fatal("restored member differs", h.Name, err)
		}
	}
	if !seen["empty/"] || len(seen) != expectedCount+2 {
		t.Fatalf("incomplete TAR inventory: %+v", seen)
	}
}

func TestBackupPreservationServiceReportReopenExportAndRecovery(t *testing.T) {
	dir := t.TempDir()
	c := Config{EvidenceRoot: filepath.Join(dir, "cases"), KeyRoot: filepath.Join(dir, "keys")}
	source := filepath.Join(dir, "original.encrypted")
	data := []byte("synthetic opaque encrypted backup; never execute or claim to decrypt")
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	s := New(c)
	if _, err := s.PreserveBackup(context.Background(), source, "IOS_BACKUP", false); err == nil {
		t.Fatal("missing consent accepted")
	}
	path, err := s.PreserveBackup(context.Background(), source, "IOS_BACKUP", true)
	if err != nil {
		t.Fatal(err)
	}
	state := s.State()
	if state["running"] == true {
		t.Fatal("session ownership not released")
	}
	var backup vault.Backup
	m, err := vault.Verify(path)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(c.KeyRoot, m.CaseID+".key")
	v, err := vault.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := v.ReadVerified("backup.json")
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(raw, &backup) != nil || !backup.Complete || backup.Kind != "IOS_BACKUP" || backup.ContentAssessment != "NOT_ANALYZED" {
		t.Fatal(backup)
	}
	raw, err = v.ReadVerified("report.json")
	var report model.Report
	if err != nil || json.Unmarshal(raw, &report) != nil || report.Acquisition == nil || report.Acquisition.Saved == nil {
		t.Fatalf("signed report lacks saved input coverage: %v", err)
	}
	saved := report.Acquisition.Saved
	if report.Acquisition.Method != "SAVED_FILE_PRESERVATION" || report.Acquisition.ReadOnlyConsent || !saved.OwnerConsent || !saved.Complete || saved.PreservedFiles != 1 || saved.PreservedBytes != int64(len(data)) || saved.OriginalSHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
		t.Fatalf("signed report differs from preserved input: %+v", saved)
	}
	raw, err = v.ReadVerified("audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if events, e := audit.Parse(raw); e != nil || len(events) < 3 {
		t.Fatal("missing authenticated audit", e)
	}
	reopened := New(c)
	if _, err = reopened.OpenSavedCase(context.Background(), path, key); err != nil {
		t.Fatal(err)
	}
	if err = reopened.Export(filepath.Join(dir, "full.zip")); err != nil {
		t.Fatal(err)
	}
	for _, dest := range []string{filepath.Join(c.EvidenceRoot, "wrong"), filepath.Join(c.KeyRoot, "wrong")} {
		if _, err = reopened.RestoreBackup(context.Background(), path, key, dest, true); err == nil {
			t.Fatal("configured private storage accepted")
		}
	}
	dest := filepath.Join(dir, "restored")
	r, err := reopened.RestoreBackup(context.Background(), path, key, dest, true)
	if err != nil || r.Status != "COMPLETE" {
		t.Fatal(r, err)
	}
	restored, err := os.ReadFile(filepath.Join(dest, "original-backup.bin"))
	if err != nil || !bytes.Equal(restored, data) {
		t.Fatal("original bytes not restored", err)
	}
	after, _ := os.ReadFile(source)
	if !bytes.Equal(after, data) {
		t.Fatal("selected source modified")
	}
}

func TestBackupPreservationMissingInputSealsIncompleteReport(t *testing.T) {
	dir := t.TempDir()
	c := Config{EvidenceRoot: filepath.Join(dir, "cases"), KeyRoot: filepath.Join(dir, "keys")}
	r, path, err := PreserveBackup(context.Background(), c, filepath.Join(dir, "missing.age"), "ANDROID_BACKUP", true)
	if err == nil || r == nil || path == "" || r.Conclusion != "INCONCLUSIVE" {
		t.Fatal(r, path, err)
	}
	if r.Acquisition == nil || r.Acquisition.Saved == nil || r.Acquisition.Saved.Complete || r.Acquisition.Saved.PreservedFiles != 0 || r.Acquisition.Saved.PreservedBytes != 0 || r.Acquisition.Saved.OriginalSHA256 != "" {
		t.Fatalf("missing source reported as preserved: %+v", r.Acquisition)
	}
	m, e := vault.Verify(path)
	if e != nil {
		t.Fatal("incomplete prefix not exportable", e)
	}
	key := filepath.Join(c.KeyRoot, m.CaseID+".key")
	if _, e = vault.RestoreBackup(context.Background(), path, key, filepath.Join(dir, "rejected"), true); e == nil {
		t.Fatal("failed capture restored as complete")
	}
}
