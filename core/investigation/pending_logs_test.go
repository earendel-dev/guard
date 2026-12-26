package investigation

import (
	"context"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInterruptedLogViewPreservesSourceAndCannotExportVerifiedCase(t *testing.T) {
	root := t.TempDir()
	v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	log, err := v.NewAuditLog()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err = log.Append("analysis", "<img src=x>", "STARTED"); err != nil {
			t.Fatal(err)
		}
	}
	log.Close()
	path := filepath.Join(v.Root, "audit.pending")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an interrupted later frame, preserving the complete earlier prefix.
	if err = os.WriteFile(path, raw[:len(raw)-7], 0600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	s := New(Config{})
	current := &model.Report{CaseID: "current"}
	s.latest = current
	s.casePath = "current-path"
	s.tamperBlocked = true
	epoch := s.BeginLogSelection()
	page, err := s.LoadSelectedPendingLogs(context.Background(), v.Root, filepath.Join(root, "keys", v.ID+".key"), epoch)
	if err != nil || !page.Pending || page.Stream != "audit.pending" || page.TailStatus != "TRUNCATED_OR_INVALID_TAIL" || page.Page.Total != 4 {
		t.Fatal(page, err)
	}
	next, err := s.QueryLogs(audit.Filter{Offset: 2, Limit: 2})
	if err != nil || !next.Pending || next.CiphertextSHA256 != page.CiphertextSHA256 || len(next.Page.Events) != 2 {
		t.Fatal(next, err)
	}
	if err = s.ExportLogCase(context.Background(), filepath.Join(root, "forbidden.zip")); err == nil {
		t.Fatal("unsigned case exported as verified")
	}
	if _, err = os.Stat(filepath.Join(root, "forbidden.zip")); !os.IsNotExist(err) {
		t.Fatal("export output created", err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) || s.latest != current || s.casePath != "current-path" || !s.tamperBlocked {
		t.Fatal("inspection changed evidence or service trust")
	}
	s.logs.expires = time.Now().Add(-time.Second)
	if _, err = s.QueryLogs(audit.Filter{}); err == nil {
		t.Fatal("pending snapshot never expired")
	}
	epoch = s.BeginLogSelection()
	s.ClearLogs()
	if _, err = s.LoadSelectedPendingLogs(context.Background(), v.Root, filepath.Join(root, "keys", v.ID+".key"), epoch); err == nil {
		t.Fatal("closed selection resurrected")
	}
	epoch = s.BeginLogSelection()
	if _, err = s.LoadSelectedPendingLogs(context.Background(), v.Root, filepath.Join(root, "missing.key"), epoch); err == nil {
		t.Fatal("missing owner key accepted")
	}
	if _, err = s.QueryLogs(audit.Filter{}); err == nil {
		t.Fatal("failed selection retained data")
	}
}
