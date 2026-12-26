//go:build linux

package investigation

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func followupConfig(t *testing.T) Config {
	t.Helper()
	root := t.TempDir()
	hash := func(path string) string {
		if _, err := os.Stat(path); err != nil && os.Getenv("GUARD_REQUIRE_SANDBOX") != "1" {
			t.Skip("native test tools unavailable")
		}
		h, e := integrity.Digest(path)
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	rules := filepath.Join(root, "test.ndb")
	if err := os.WriteFile(rules, []byte("GuardFollowup:0:0:00112233445566778899aabbccdd\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"), PythonSandbox: &process.SandboxConfig{BubblewrapSHA256: hash("/usr/bin/bwrap"), PrlimitSHA256: hash("/usr/bin/prlimit")}, NativeEngines: []engines.CapturedConfig{{Kind: "clamav", ExecutableSHA256: hash("/usr/bin/clamscan"), RulesPath: rules, RulesSHA256: hash(rules), RulesFormat: "ndb", Publisher: "Synthetic", Version: "fixture", License: "CC0-1.0", Expires: time.Now().Add(time.Hour)}}}
	return cfg
}

func TestExtendedClamAVSelection(t *testing.T) {
	cfg := followupConfig(t)
	s := New(cfg)
	ctx := t.Context()
	source, key := resumeFixture(t, cfg, false, false)
	id, err := s.OpenSavedCase(ctx, source, key)
	if err != nil {
		t.Fatal(err)
	}
	_, pin, err := vault.SignedCaseIdentity(source)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.StateSince(id)["clamav_followup"]; got != (ClamAVFollowup{Mode: "FILES", Limited: 1}) {
		t.Fatalf("offer %+v", got)
	}
	if _, err = s.ExtendedClamAV(ctx, "stale", "FILES", "", ""); err == nil {
		t.Fatal("accepted different case")
	}
	if _, err = s.ExtendedClamAV(ctx, id, "COPY", "", ""); err == nil {
		t.Fatal("accepted scope change")
	}
	s.running = true
	if s.State()["clamav_followup"] != nil {
		t.Fatal("offered during scan")
	}
	if _, err = s.ExtendedClamAV(ctx, id, "FILES", "", ""); err == nil {
		t.Fatal("duplicate start")
	}
	s.running = false
	path, err := s.ExtendedClamAV(ctx, id, "FILES", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if path == "" || path == source || s.State()["long_clamav"] != false || s.State()["clamav_followup"] != nil {
		t.Fatal("wrong scope or settings persisted")
	}
	_, after, err := vault.SignedCaseIdentity(source)
	if err != nil || after != pin {
		t.Fatal("source changed")
	}
	_, r, err := openAuthenticatedReport(ctx, path, filepath.Join(cfg.KeyRoot, filepath.Base(path)+".key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range r.Checks {
		if c.ID == "retry-clamav" && c.ClamAVTiming == "EXTENDED" && c.Scanner != nil && c.Scanner.Eligible == 2 && c.Scanner.Completed == 2 {
			return
		}
	}
	t.Fatalf("unexpected supplement %+v", r.Checks)
}

// Simulate a limited outcome in the UI selection only. The on-disk copy
// remains signed, and replay must succeed after the source folder is moved.
func TestExtendedClamAVSavedCopy(t *testing.T) {
	cfg := followupConfig(t)
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, "private", "var", "mobile", "Library", "Safari", "History.db")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("inert file for offline source selection"), 0600); err != nil {
		t.Fatal(err)
	}
	_, source, err := ImportIOSFilesystem(ctx, cfg, dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(path, path+".moved"); err != nil {
		t.Fatal(err)
	}
	s := New(cfg)
	id, err := s.OpenSavedCase(ctx, source, filepath.Join(cfg.KeyRoot, filepath.Base(source)+".key"))
	if err != nil {
		t.Fatal(err)
	}
	if s.State()["clamav_followup"] != nil {
		t.Fatal("complete check offered")
	}
	for i := range s.latest.Checks {
		c := &s.latest.Checks[i]
		if c.Tool == "clamav" && c.Scanner != nil && c.Scanner.Completed > 0 {
			c.Status = "PARTIAL"
			c.Scanner.Completed--
			c.Scanner.Limited++
		}
	}
	if offer := s.State()["clamav_followup"]; offer != (ClamAVFollowup{Mode: "COPY", Limited: 1}) {
		t.Fatalf("offer %+v", offer)
	}
	dest, err := s.ExtendedClamAV(ctx, id, "COPY", "", "")
	if err != nil || dest == source || dest == "" {
		t.Fatalf("copy: %s %v", dest, err)
	}
	_, r, err := openAuthenticatedReport(ctx, dest, filepath.Join(cfg.KeyRoot, filepath.Base(dest)+".key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range r.Checks {
		if c.Tool == "clamav" && c.ClamAVTiming == "EXTENDED" && c.Scanner != nil && c.Scanner.Completed == 1 {
			return
		}
	}
	t.Fatal("copy did not receive the extended ClamAV allowance")
}

func TestExtendedClamAVSupplement(t *testing.T) {
	cfg := followupConfig(t)
	ctx := t.Context()
	source, key := resumeFixture(t, cfg, false, false)
	other, wrongKey := resumeFixture(t, cfg, false, false)
	first, err := loadScanSource(ctx, source, key)
	if err != nil {
		t.Fatal(err)
	}
	files, err := first.inputs()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(cfg.EvidenceRoot, cfg.KeyRoot)
	if err != nil {
		t.Fatal(err)
	}
	log, err := v.NewAuditLog()
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	if err = log.Append("offline-retry", first.v.ID, "STARTED"); err != nil {
		t.Fatal(err)
	}
	plan := scanPlanRecord{Source: first.v.ID, Parent: first.token, Targets: map[string][]string{"clamav": {"two.apk"}}, Digests: map[string]string{"two.apk": files["two.apk"].digest}}
	if err = saveScanPlan(v, plan); err != nil {
		t.Fatal(err)
	}
	report := &model.Report{Schema: 1, CaseID: v.ID, Started: time.Now().UTC(), Host: map[string]any{}, Device: map[string]string{}, Findings: []model.Finding{}, Checks: []model.Check{
		{ID: "native-retry-source", Status: "COMPLETED", Artifact: scanCheckpoint, ArtifactSHA256: v.Entries[0].SHA256},
		{ID: "retry-clamav", Tool: "clamav", Status: "PARTIAL", ClamAVTiming: "RETRY", Scanner: &model.ScannerCoverage{Eligible: 1, Limited: 1}},
	}}
	if err = finalizeCase(v, report, log, filepath.Join(v.Root, "audit.pending"), "fixture"); err != nil {
		t.Fatal(err)
	}
	s := New(cfg)
	id, err := s.OpenSavedCase(ctx, v.Root, filepath.Join(cfg.KeyRoot, v.ID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ExtendedClamAV(ctx, id, "SUPPLEMENT", other, wrongKey); err == nil || s.State()["case_id"] != id {
		t.Fatal("unrelated parent accepted or selection lost")
	}
	dest, err := s.ExtendedClamAV(ctx, id, "SUPPLEMENT", source, key)
	if err != nil {
		t.Fatal(err)
	}
	next, err := loadScanSource(ctx, dest, filepath.Join(cfg.KeyRoot, filepath.Base(dest)+".key"))
	if err != nil {
		t.Fatal(err)
	}
	if targets := next.checkpoint.Targets["clamav"]; len(targets) != 1 || targets[0] != "two.apk" {
		t.Fatal("previous scope lost", targets)
	}
}
