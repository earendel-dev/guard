package investigation

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

func TestOpenSavedCaseVerifiesHistoricalReportAndPreservesTrust(t *testing.T) {
	original, key := logCase(t, false)
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	v, err := vault.New(filepath.Join(root, "cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := original.ReadVerified("audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Put("audit.jsonl", raw); err != nil {
		t.Fatal(err)
	}
	report := model.Report{Schema: 1, CaseID: v.ID, Host: map[string]any{"trust": "UNKNOWN"}, Device: map[string]string{}, Checks: []model.Check{}, Findings: []model.Finding{}, Conclusion: "INCONCLUSIVE"}
	raw, _ = json.Marshal(report)
	if err = v.Put("report.json", raw); err != nil {
		t.Fatal(err)
	}
	if _, err = v.Finalize(); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(v.Root, "manifest.json"))
	s := New(Config{})
	s.tamperBlocked = true
	if _, err = s.OpenSavedCase(context.Background(), v.Root, filepath.Join(keys, v.ID+".key")); err != nil {
		t.Fatal(err)
	}
	if s.latest.CaseID != v.ID || !s.tamperBlocked || s.savedSignature == "" {
		t.Fatal("historical case reset trust or lost export identity")
	}
	if err = s.Export(filepath.Join(root, "full.zip")); err != nil {
		t.Fatal(err)
	}
	if path, err := s.ExportCaseUsing(t.Context(), func(caseID string) (string, error) {
		if caseID != v.ID {
			t.Fatal("confirmation is not tied to the selected case", caseID)
		}
		return "", nil
	}); err != nil || path != "" {
		t.Fatalf("cancelled export must return no output: %q, %v", path, err)
	}
	substituted := filepath.Join(root, "substituted.zip")
	if _, err := s.ExportCaseUsing(t.Context(), func(string) (string, error) {
		if err := os.Rename(v.Root, filepath.Join(root, "retained")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(original.Root, v.Root); err != nil {
			t.Fatal(err)
		}
		return substituted, nil
	}); err == nil {
		t.Fatal("replacement while choosing a destination was exported")
	}
	if _, err = os.Lstat(substituted); !os.IsNotExist(err) {
		t.Fatal("replacement created a destination", err)
	}
	if err = os.Rename(v.Root, original.Root); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(root, "retained"), v.Root); err != nil {
		t.Fatal(err)
	}
	selected := s.latest
	if _, err = s.OpenSavedCase(context.Background(), v.Root, key); err == nil || s.latest != selected {
		t.Fatal("wrong key replaced current case")
	}
	if _, err = s.OpenSavedCase(context.Background(), original.Root, key); err == nil || s.latest != selected {
		t.Fatal("case without report replaced current case")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = s.OpenSavedCase(ctx, v.Root, filepath.Join(keys, v.ID+".key")); err == nil {
		t.Fatal("cancelled selection accepted")
	}
	after, _ := os.ReadFile(filepath.Join(v.Root, "manifest.json"))
	if string(before) != string(after) {
		t.Fatal("source changed")
	}
	if err = os.WriteFile(filepath.Join(v.Root, "report.json.sealed"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = s.Export(filepath.Join(root, "changed.zip")); err == nil {
		t.Fatal("changed selected inventory exported")
	}
}
