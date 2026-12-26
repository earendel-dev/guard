package investigation

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

func logCase(t *testing.T, badChain bool) (*vault.Vault, string) {
	t.Helper()
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	v, err := vault.New(filepath.Join(root, "cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(root, "fixture-audit.pending")
	log, err := audit.New(pending)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 205; i++ {
		status := "COMPLETED"
		if i%2 == 0 {
			status = "BLOCKED"
		}
		if err = log.Append("analysis", "fixture-ioc", status); err != nil {
			t.Fatal(err)
		}
	}
	log.Close()
	raw, err := os.ReadFile(pending)
	if err != nil {
		t.Fatal(err)
	}
	if badChain {
		raw = bytes.Replace(raw, []byte(`"sequence":2`), []byte(`"sequence":99`), 1)
	}
	if err = v.Put("audit.jsonl", raw); err != nil {
		t.Fatal(err)
	}
	if err = v.Put("original.bin", []byte("entire original artifact retained")); err != nil {
		t.Fatal(err)
	}
	if _, err = v.Finalize(); err != nil {
		t.Fatal(err)
	}
	return v, filepath.Join(keys, v.ID+".key")
}

func TestVerifiedLogSearchRetainsWholeCaseAndCurrentInvestigation(t *testing.T) {
	ctx := context.Background()
	v, key := logCase(t, false)
	s := New(Config{})
	s.latest = &model.Report{CaseID: "current-investigation"}
	s.casePath = "current-investigation-path"
	s.progress = "FINISHED"
	before, err := os.ReadFile(filepath.Join(v.Root, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	page, err := s.LoadLogs(ctx, v.Root, key)
	if err != nil || page.CaseID != v.ID || page.Page.Total != 205 || len(page.Page.Events) != 100 || !page.Page.HasMore {
		t.Fatal(page.Page, err)
	}
	page, err = s.QueryLogs(audit.Filter{Status: "COMPLETED", Offset: 100, Limit: 100})
	if err != nil || page.Page.Matched != 102 || len(page.Page.Events) != 2 || page.Page.HasMore {
		t.Fatal(page.Page, err)
	}
	export := filepath.Join(t.TempDir(), "complete.zip")
	if err = s.ExportLogCase(ctx, export); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.OpenReader(export)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	if len(archive.File) != 3 {
		t.Fatal("log filter changed full case export")
	}
	expected := map[string]bool{"manifest.json": true, "audit.jsonl.sealed": true, "original.bin.sealed": true}
	for _, file := range archive.File {
		if !expected[file.Name] {
			t.Fatal("unexpected archive member", file.Name)
		}
		raw, err := os.ReadFile(filepath.Join(v.Root, file.Name))
		if err != nil {
			t.Fatal(err)
		}
		reader, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		exported, err := io.ReadAll(reader)
		reader.Close()
		if err != nil || !bytes.Equal(raw, exported) {
			t.Fatal("export changed original sealed bytes", file.Name, err)
		}
	}
	after, err := os.ReadFile(filepath.Join(v.Root, "manifest.json"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("view changed original manifest", err)
	}
	if s.latest.CaseID != "current-investigation" || s.casePath != "current-investigation-path" || s.progress != "FINISHED" {
		t.Fatal("log view replaced current session")
	}
	invalidated := filepath.Join(t.TempDir(), "invalidated.zip")
	if _, err = s.ExportLogCaseUsing(ctx, func(caseID string) (string, error) {
		if caseID != v.ID {
			t.Fatal("confirmation is not tied to the selected log view", caseID)
		}
		s.ClearLogs()
		return invalidated, nil
	}); err == nil {
		t.Fatal("invalidated log selection was exported")
	}
	if _, err = os.Lstat(invalidated); !os.IsNotExist(err) {
		t.Fatal("invalidated export wrote an output", err)
	}
	if _, err = s.QueryLogs(audit.Filter{}); err == nil {
		t.Fatal("closed log view remained accessible")
	}
	epoch := s.BeginLogSelection()
	s.ClearLogs()
	if _, err = s.LoadSelectedLogs(ctx, v.Root, key, epoch); err == nil {
		t.Fatal("cancelled native selection reopened view")
	}
}

func TestLogViewerRejectsWrongKeyTamperingExpiryAndCaseSubstitution(t *testing.T) {
	ctx := context.Background()
	v, key := logCase(t, false)
	other, otherKey := logCase(t, false)
	bad, badKey := logCase(t, true)
	s := New(Config{})
	if _, err := s.LoadLogs(ctx, v.Root, key); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadLogs(ctx, v.Root, otherKey); err == nil {
		t.Fatal("wrong owner key accepted")
	}
	if _, err := s.QueryLogs(audit.Filter{}); err == nil {
		t.Fatal("failed load exposed previous case rows")
	}
	if _, err := s.LoadLogs(ctx, bad.Root, badKey); err == nil {
		t.Fatal("valid outer signature hid broken audit chain")
	}
	if _, err := s.LoadLogs(ctx, v.Root, key); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.logs.expires = time.Now().Add(-time.Second)
	s.mu.Unlock()
	if _, err := s.QueryLogs(audit.Filter{}); err == nil {
		t.Fatal("expired view accessible")
	}
	if _, err := s.LoadLogs(ctx, v.Root, key); err != nil {
		t.Fatal(err)
	}
	// A different valid signed case cannot replace the selected case for export.
	s.mu.Lock()
	s.logs.root = other.Root
	s.mu.Unlock()
	if err := s.ExportLogCase(ctx, filepath.Join(t.TempDir(), "wrong.zip")); err == nil {
		t.Fatal("export accepted substituted case")
	}
	if err := os.WriteFile(filepath.Join(v.Root, "untracked"), []byte("hidden"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadLogs(ctx, v.Root, key); err == nil {
		t.Fatal("case with untracked files accepted")
	}
}
