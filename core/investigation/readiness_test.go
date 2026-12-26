package investigation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
)

func readinessEngine(t *testing.T, snapshot ReadinessSnapshot, id string) EngineReadiness {
	t.Helper()
	for _, row := range snapshot.Engines {
		if row.ID == id {
			return row
		}
	}
	t.Fatal("engine missing", id)
	return EngineReadiness{}
}

func TestReadinessVerifiesFilesWithoutExecutingOrReplacingEvidence(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "never-execute")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 97\n"), 0700); err != nil {
		t.Fatal(err)
	}
	hash, _ := integrity.Digest(path)
	s := New(Config{ADB: path, ADBSHA256: hash, Python: path, PythonSHA256: hash, PostureScript: path, PostureSHA256: hash})
	r := &model.Report{CaseID: "existing-case"}
	s.latest = r
	s.casePath = "existing-path"
	s.tamperBlocked = true
	s.progress = "RUNTIME_REVIEW_REQUIRED"
	before, _ := os.ReadFile(path)
	snapshot, err := s.Readiness(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	adb := readinessEngine(t, snapshot, "adb")
	if snapshot.Executed || !snapshot.IntegrityBlocked || snapshot.Checked.IsZero() || adb.State != "FILES_VERIFIED" || adb.Files[0].Observed != hash {
		t.Fatal("file check did not preserve scope", snapshot)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) || s.latest != r || s.casePath != "existing-path" || !s.tamperBlocked || s.running || s.updating || s.progress != "RUNTIME_REVIEW_REQUIRED" {
		t.Fatal("readiness changed case, latch or source file")
	}
	if state := readinessEngine(t, snapshot, "yara-x").State; state != "NOT_CONFIGURED" && state != "UNSUPPORTED" {
		t.Fatal("missing engine promoted")
	}
}

func TestReadinessDistinguishesMissingModifiedAndInvalidPins(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "component")
	os.WriteFile(path, []byte("reviewed"), 0600)
	hash, _ := integrity.Digest(path)
	for _, item := range []struct{ name, path, pin, want string }{
		{"missing", filepath.Join(root, "absent"), hash, "MISSING"},
		{"changed", path, strings.Repeat("0", 64), "INTEGRITY_FAILED"},
		{"pin", path, "invalid", "INVALID_PIN"},
		{"relative", "relative-component", hash, "INVALID_PATH"},
		{"directory", root, hash, "UNREADABLE"},
	} {
		t.Run(item.name, func(t *testing.T) {
			snapshot, err := inspectReadiness(context.Background(), Config{ADB: item.path, ADBSHA256: item.pin}, "windows/amd64", false)
			if err != nil {
				t.Fatal(err)
			}
			row := readinessEngine(t, snapshot, "adb")
			if row.State != "BLOCKED" || row.Files[0].Status != item.want {
				t.Fatal(row)
			}
		})
	}
	snapshot, err := inspectReadiness(context.Background(), Config{}, "windows/amd64", false)
	if err != nil {
		t.Fatal(err)
	}
	if readinessEngine(t, snapshot, "adb").State != "NOT_CONFIGURED" || readinessEngine(t, snapshot, "mvt").State != "UNSUPPORTED" {
		t.Fatal("missing/platform scope hidden")
	}
}

func TestReadinessRefusesActiveSessionsAndCancellation(t *testing.T) {
	s := New(Config{})
	s.running = true
	if _, err := s.Readiness(context.Background()); err == nil {
		t.Fatal("readiness overlapped analysis")
	}
	s.running = false
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Readiness(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled check started", err)
	}
	if s.running || s.updating {
		t.Fatal("cancelled check retained ownership")
	}
}

func TestReadinessShowsOnlyBoundedMaintenanceReceiptFields(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "profile.json")
	if err := os.WriteFile(configPath, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	hash, err := integrity.Digest(configPath)
	if err != nil {
		t.Fatal(err)
	}
	service := New(Config{ConfigPath: configPath, ConfigSHA256: hash})
	inspect := func() *MaintenanceSnapshot {
		t.Helper()
		snapshot, err := service.Readiness(t.Context())
		if err != nil || snapshot.Executed || readinessEngine(t, snapshot, "adb").State != "NOT_CONFIGURED" {
			t.Fatalf("receipt influenced file checks: %+v, %v", snapshot, err)
		}
		return snapshot.Maintenance
	}
	if inspect() != nil {
		t.Fatal("reported maintenance without a receipt")
	}
	receipt := filepath.Join(root, "engine-maintenance-last.json")
	write := func(raw string) {
		t.Helper()
		if err := os.WriteFile(receipt, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"checked_at":"2026-12-04T02:17:01Z","adb_engine":{"status":"UP_TO_DATE","detail":"private evidence path"},
		"pending_review":["adb","mobile_catalog"],"sources_unavailable":["reversinglabs_rules"],
		"yara_family_rules":{"status":"NOT_ENROLLED"},"unsupported":{"status":"UPDATED"},"official_release_checks":{
		"adb":{"latest":"v37.1.0","version_status":"REVIEW_REQUIRED"},"":{"latest":"unexpected","version_status":"REVIEW_REQUIRED"},
		"eset_rules":{"latest":"39ea4d9e","status":"CHECKED"},"reversinglabs_rules":{"latest":"<image>","status":"CHECKED"},
		"yara_forge_rules":{"latest":"20261129","status":"CHECKED"}}}`)
	status := inspect()
	if status == nil || status.Status != "REPORTED" || len(status.Results) != 5 || status.CheckedAt == nil ||
		status.Results[0] != (MaintenanceStage{"adb_engine", "UP_TO_DATE", "REVIEW_REQUIRED", "v37.1.0"}) ||
		status.Results[1] != (MaintenanceStage{ID: "yara_family_rules", Status: "NOT_ENROLLED"}) ||
		status.Results[2] != (MaintenanceStage{ID: "eset_rules", Status: "RULE_SOURCE_TRACKED", Latest: "39ea4d9e"}) ||
		status.Results[3] != (MaintenanceStage{ID: "reversinglabs_rules", Status: "SOURCE_UNAVAILABLE"}) ||
		status.Results[4] != (MaintenanceStage{ID: "yara_forge_rules", Status: "RULE_SOURCE_TRACKED", Latest: "20261129"}) {
		t.Fatalf("unexpected maintenance projection: %+v", status)
	}
	encoded, err := json.Marshal(status)
	if err != nil || strings.Contains(string(encoded), "private evidence path") {
		t.Fatal("unexpected data in webview receipt", err)
	}
	write(`{"checked_at":"2026-12-04T02:17:01Z","adb_engine":{"status":"<img>"},"official_release_checks":{
		"adb":{"latest":"<img>","version_status":"REVIEW_REQUIRED"}}}`)
	if got := inspect(); got == nil || len(got.Results) != 1 || got.Results[0].Status != "UNKNOWN" || got.Results[0].Latest != "" {
		t.Fatalf("unrecognized receipt fields appeared as reviewed values: %+v", got)
	}
	write(`{"checked_at":"invalid","adb_engine":{"status":"UPDATED"}}`)
	if got := inspect(); got == nil || got.Status != "UNAVAILABLE" || len(got.Results) != 0 {
		t.Fatalf("malformed report looked successful: %+v", got)
	}
}

func TestReadinessOversizedFileRejectedBeforeHashing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = file.Truncate(257 << 20); err != nil {
		file.Close()
		t.Fatal(err)
	}
	file.Close()
	snapshot, err := inspectReadiness(context.Background(), Config{ADB: path, ADBSHA256: strings.Repeat("0", 64)}, "windows/amd64", false)
	if err != nil {
		t.Fatal(err)
	}
	row := readinessEngine(t, snapshot, "adb")
	if row.State != "BLOCKED" || row.Files[0].Status != "BUDGET_EXCEEDED" || row.Files[0].Observed != "" {
		t.Fatal("oversized file was hashed", row)
	}
}

func TestReadinessActiveDatabaseSignatureFailureCannotLookVerified(t *testing.T) {
	root := t.TempDir()
	source := syntheticIOC(t, filepath.Join(root, "ioc"))
	path := filepath.Join(root, "python")
	os.WriteFile(path, []byte("inert runtime"), 0600)
	hash, _ := integrity.Digest(path)
	c := Config{IOC: source, Python: path, PythonSHA256: hash}
	snapshot, err := inspectReadiness(context.Background(), c, "linux/amd64", false)
	if err != nil {
		t.Fatal(err)
	}
	row := readinessEngine(t, snapshot, "ioc")
	if row.DatabaseHealth != "CURRENT" || row.State != "BLOCKED" || row.Reason != "SANDBOX_REQUIRED" {
		t.Fatal("database health hid missing sandbox", row)
	}
	c.IOC.Database.PublicKey = strings.Repeat("A", 44)
	snapshot, err = inspectReadiness(context.Background(), c, "linux/amd64", false)
	if err != nil {
		t.Fatal(err)
	}
	row = readinessEngine(t, snapshot, "ioc")
	if row.State != "BLOCKED" || row.Reason != "DATABASE_UNVERIFIED" || row.DatabaseHealth == "CURRENT" {
		t.Fatal("wrong publisher key accepted", row)
	}
	c.IOC = syntheticIOCWithBundleUpdatedAt(t, filepath.Join(root, "expired-ioc"),
		json.RawMessage(`{"type":"bundle","objects":[]}`), time.Now().UTC().Add(-49*time.Hour))
	snapshot, err = inspectReadiness(context.Background(), c, "linux/amd64", false)
	if err != nil {
		t.Fatal(err)
	}
	row = readinessEngine(t, snapshot, "ioc")
	if row.State != "BLOCKED" || row.Reason != "DATABASE_EXPIRED" || row.DatabaseHealth != "EXPIRED" {
		t.Fatal("expiry was not distinguished from an unverifiable source", row)
	}
}

func TestAndroidQFReadinessIncludesTransport(t *testing.T) {
	root := t.TempDir()
	c := Config{AndroidQF: filepath.Join(root, "missing-androidqf"), ADB: filepath.Join(root, "missing-adb"), ADBSHA256: strings.Repeat("a", 64), PythonSandbox: &process.SandboxConfig{}}
	snapshot, err := inspectReadiness(t.Context(), c, "linux/amd64", false)
	if err != nil {
		t.Fatal(err)
	}
	row := readinessEngine(t, snapshot, "androidqf-live")
	if row.State != "BLOCKED" || row.MetadataModules != 0 || len(row.Files) < 5 || row.Files[4].Name != "missing-adb" || row.Files[4].Status != "MISSING" {
		t.Fatal(row)
	}
	if len(androidQFMetadataModules()) != 12 {
		t.Fatal("unexpected metadata scope")
	}
}
