package investigation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/guard"
	"github.com/earendel-dev/guard/core/vault"
)

func TestLiveTamperPreservesPartialCaseAndBlocksSubsequentWorkAfterRestoration(t *testing.T) {
	root := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := broker.Digest(self)
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "analyzer.py")
	original := []byte("synthetic original analyzer; not executed in this fixture")
	if err := os.WriteFile(script, original, 0600); err != nil {
		t.Fatal(err)
	}
	scriptHash, _ := broker.Digest(script)
	callsPath := filepath.Join(root, "calls")
	t.Setenv("GUARD_ADB_FIXTURE", "1")
	t.Setenv("GUARD_TAMPER_TARGET", script)
	t.Setenv("GUARD_FIXTURE_CALL_LOG", callsPath)
	c := Config{ADB: self, ADBSHA256: hash, Python: self, PythonSHA256: hash, PostureScript: script, PostureSHA256: scriptHash, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	c.ConfigPath = filepath.Join(root, "operator.json")
	configBytes, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(c.ConfigPath, configBytes, 0600); err != nil {
		t.Fatal(err)
	}
	c.ConfigSHA256, _ = broker.Digest(c.ConfigPath)
	s := New(c)
	report, err := s.Run(context.Background(), "FIXTURE", true, false)
	if !errors.Is(err, guard.ErrUntrusted) || report == nil || report.Host["trust"] != "TAMPERING_SUSPECTED" || report.Conclusion != "INCONCLUSIVE" {
		t.Fatal("tamper was hidden or destroyed the partial report", err, report)
	}
	path := s.State()["case_path"].(string)
	opened, err := vault.Open(path, filepath.Join(c.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal("tampered session not exportable", err)
	}
	raw, err := opened.ReadVerified("properties.txt")
	if err != nil || !strings.Contains(string(raw), "Synthetic") {
		t.Fatal("completed acquisition lost", err)
	}
	raw, err = opened.ReadVerified("runtime.integrity.json")
	if err != nil {
		t.Fatal(err)
	}
	var snapshot guard.Snapshot
	if json.Unmarshal(raw, &snapshot) != nil || snapshot.FirstViolation == nil || snapshot.FirstViolation.Path != script || (snapshot.FirstViolation.Kind != "DIGEST_CHANGED" && snapshot.FirstViolation.Kind != "FILE_MUTATION_EVENT") || snapshot.FirstViolation.AffectedAfter.IsZero() {
		t.Fatal("affected component/timing not retained", string(raw))
	}
	state := s.StateSince(report.CaseID)
	reason, _ := state["integrity_failure_reason"].(string)
	if !strings.Contains(reason, snapshot.FirstViolation.Kind) || strings.Contains(reason, script) {
		t.Fatalf("missing or overexposed integrity diagnosis: %q", reason)
	}
	if _, sent := state["report"]; sent {
		t.Fatal("diagnosis required retransmitting a known signed report")
	}
	if err = os.WriteFile(script, original, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Devices(context.Background()); !errors.Is(err, guard.ErrUntrusted) {
		t.Fatal("restored bytes silently cleared device block", err)
	}
	if _, err = s.Run(context.Background(), "FIXTURE", true, false); !errors.Is(err, guard.ErrUntrusted) {
		t.Fatal("new live session allowed without review", err)
	}
	for _, attempt := range []func() error{
		func() error { _, err := s.ReplayCase(context.Background(), "NOT_OPENED", "NOT_OPENED"); return err },
		func() error { _, err := s.ImportAndroidQF(context.Background(), "NOT_OPENED", true); return err },
		func() error { _, err := s.ImportIOSBackup(context.Background(), "NOT_OPENED", true); return err },
	} {
		if err := attempt(); !errors.Is(err, guard.ErrUntrusted) {
			t.Fatal("another workflow bypassed the latched service block", err)
		}
	}
	if s.State()["integrity_blocked"] != true || s.State()["report"] != report {
		t.Fatal("blocked attempt cleared current evidence or alert")
	}
	if err := s.Export(filepath.Join(root, "complete-partial.zip")); err != nil {
		t.Fatal("evidence export blocked after tampering", err)
	}
	if s.State()["integrity_persistence"] != "RECORDED_BLOCK" || report.Host["integrity_persistence"] != "RECORDED_BLOCK" {
		t.Fatal("actual live failure did not retain durable stop disclosure", s.State())
	}
	runLatchRestartProcess(t, c, path, filepath.Join(c.KeyRoot, report.CaseID+".key"))
	log, err := os.ReadFile(callsPath)
	if err != nil || strings.Count(string(log), "\n") != 2 {
		t.Fatal("acquisition continued after tamper detection", string(log), err)
	}
	if _, err = s.OpenSavedCase(context.Background(), path, filepath.Join(c.KeyRoot, report.CaseID+".key")); err != nil {
		t.Fatal("could not reopen retained case", err)
	}
	if state = s.State(); state["integrity_blocked"] != true || state["integrity_failure_reason"] != nil {
		t.Fatal("historical report was presented as a new integrity event or cleared the block")
	}
}

func TestRejectedIntegrityBaselineFinalizesExportableCaseWithoutAcquisition(t *testing.T) {
	root := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := broker.Digest(self)
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "analyzer.py")
	if err := os.WriteFile(script, []byte("synthetic analyzer; not executed"), 0600); err != nil {
		t.Fatal(err)
	}
	callsPath := filepath.Join(root, "calls")
	t.Setenv("GUARD_ADB_FIXTURE", "1")
	t.Setenv("GUARD_FIXTURE_CALL_LOG", callsPath)
	c := Config{ADB: self, ADBSHA256: hash, Python: self, PythonSHA256: hash, PostureScript: script, PostureSHA256: strings.Repeat("0", 64), EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	s := New(c)
	report, err := s.Run(context.Background(), "FIXTURE", true, false)
	if !errors.Is(err, guard.ErrUntrusted) || report == nil || report.Conclusion != "INCONCLUSIVE" || report.Host["trust"] != "TAMPERING_SUSPECTED" {
		t.Fatal("rejected baseline discarded failure evidence", report, err)
	}
	for _, check := range report.Checks {
		if check.ID != "runtime-file-integrity" && check.Status != "NOT_RUN" {
			t.Fatal("acquisition ran after baseline rejection", check)
		}
	}
	if err := s.Export(filepath.Join(root, "failed-preflight.zip")); err != nil {
		t.Fatal("failed preflight case not exportable", err)
	}
	log, err := os.ReadFile(callsPath)
	if err != nil || string(log) != "devices -l\n" {
		t.Fatal("device read issued after integrity rejection", string(log), err)
	}
	if s.State()["integrity_blocked"] != true {
		t.Fatal("baseline rejection did not latch service block")
	}
	reason, _ := s.State()["integrity_failure_reason"].(string)
	if !strings.Contains(reason, "Initial pinned-file verification failed (DIGEST_CHANGED)") {
		t.Fatalf("initial pin mismatch was not distinguished: %q", reason)
	}
}
