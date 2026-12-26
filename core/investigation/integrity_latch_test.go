package investigation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/guard"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func latchTestConfig(t *testing.T) Config {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "operator.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	hash, _ := broker.Digest(path)
	return Config{ConfigPath: path, ConfigSHA256: hash, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
}

func assertPersistentWorkBlocked(t *testing.T, s *Service, c Config) {
	t.Helper()
	ctx := context.Background()
	if s.State()["integrity_blocked"] != true || s.State()["progress"] != "RUNTIME_REVIEW_REQUIRED" {
		t.Fatal("persistent block was not exposed", s.State())
	}
	for _, attempt := range []func() error{
		func() error { _, err := s.Devices(ctx); return err },
		func() error { _, err := s.Run(ctx, "NOT_CONTACTED", true, false); return err },
		func() error { _, err := s.ReplayCase(ctx, "NOT_OPENED", "NOT_OPENED"); return err },
		func() error { _, err := s.ImportAndroidQF(ctx, "NOT_OPENED", true); return err },
		func() error { _, err := s.ImportIOSBackup(ctx, "NOT_OPENED", true); return err },
		// These public functions are used directly by the headless CLI.
		func() error { _, _, err := Reanalyze(ctx, c, "NOT_OPENED", "NOT_OPENED"); return err },
		func() error { _, _, err := ImportAndroidQF(ctx, c, "NOT_OPENED", true); return err },
		func() error { _, _, err := ImportIOSBackup(ctx, c, "NOT_OPENED", true); return err },
	} {
		if err := attempt(); !errors.Is(err, guard.ErrUntrusted) {
			t.Fatal("persistent gate opened or touched a saved source", err)
		}
	}
	if _, err := os.Stat(c.EvidenceRoot); !os.IsNotExist(err) {
		t.Fatal("rejected restart created evidence output", err)
	}
}

func TestIntegrityLatchExistingEntriesAreInertAndNeverOverwritten(t *testing.T) {
	for _, kind := range []string{"empty", "malformed", "directory", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			c := latchTestConfig(t)
			path, err := integrityLatchPath(c)
			if err != nil {
				t.Fatal(err)
			}
			payload := []byte("<script>not a command or a valid trust review</script>")
			switch kind {
			case "empty":
				err = os.WriteFile(path, nil, 0600)
			case "malformed":
				err = os.WriteFile(path, payload, 0600)
			case "directory":
				err = os.Mkdir(path, 0700)
			case "symlink":
				target := filepath.Join(filepath.Dir(path), "untouched")
				if err = os.WriteFile(target, payload, 0600); err == nil {
					err = os.Symlink(target, path)
				}
				if err != nil {
					t.Skip("symlink privilege unavailable", err)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			s := New(c)
			assertPersistentWorkBlocked(t, s, c)
			s.latchIntegrityFailure()
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) || before.ModTime() != after.ModTime() || before.Size() != after.Size() {
				t.Fatal("stop entry was modified", err)
			}
			if kind == "malformed" || kind == "symlink" {
				bytes, err := os.ReadFile(path) // fixture assertion, never product behavior
				if err != nil || string(bytes) != string(payload) {
					t.Fatal("inert contents/target changed", err)
				}
			}
		})
	}
}

func TestIntegrityLatchConcurrentPublicationAndRunningServiceRefresh(t *testing.T) {
	c := latchTestConfig(t)
	alreadyOpen := New(c)
	if alreadyOpen.State()["integrity_persistence"] != "NO_RECORDED_BLOCK" {
		t.Fatal("absence was presented as trusted or blocked")
	}
	_, done, err := alreadyOpen.sourceTask(context.Background(), "READINESS_CHECK", false)
	if err != nil {
		t.Fatal(err)
	}
	path, _ := integrityLatchPath(c)
	var group sync.WaitGroup
	for range 12 {
		group.Go(func() {
			if status := persistIntegrityLatch(path); status != "RECORDED_BLOCK" {
				t.Error("concurrent publication failed", status)
			}
		})
	}
	group.Wait()
	// Gate refresh must not depend on a UI status poll or constructing a new service.
	if _, err := alreadyOpen.Devices(context.Background()); !errors.Is(err, guard.ErrUntrusted) {
		t.Fatal("already-open service missed another process's stop", err)
	}
	done()
	alreadyOpen.progressTo("FINISHED")
	assertPersistentWorkBlocked(t, alreadyOpen, c)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if alreadyOpen.State()["integrity_blocked"] != true {
		t.Fatal("external deletion cleared an observed in-memory block")
	}
}

func TestIntegrityLatchStorageFailureAndMemoryOnlyAreExplicit(t *testing.T) {
	c := latchTestConfig(t)
	s := New(c)
	// Replace this fixture's parent by a regular file: deterministic on Windows,
	// ordinary Linux and root CI, unlike a permission-only denial fixture.
	if err := os.Remove(c.ConfigPath); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Dir(c.ConfigPath)
	if err := os.Remove(parent); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(parent, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	s.latchIntegrityFailure()
	if s.State()["integrity_persistence"] != "WRITE_FAILED" || s.State()["integrity_blocked"] != true {
		t.Fatal("failed publication claimed durable success", s.State())
	}
	if New(c).State()["integrity_persistence"] != "CHECK_FAILED" {
		t.Fatal("uncheckable stop location did not fail closed")
	}
	memory := New(Config{})
	memory.latchIntegrityFailure()
	if memory.State()["integrity_persistence"] != "MEMORY_ONLY" || !memory.tamperBlocked {
		t.Fatal("embedded invocation claimed persistence")
	}
}

func TestDirectOfflineIntegrityFailuresPersistAcrossServiceConstruction(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("external profiles are qualified on Linux amd64")
	}
	for _, mode := range []string{"replay", "androidqf", "ios"} {
		t.Run(mode, func(t *testing.T) {
			c := latchTestConfig(t)
			fake := filepath.Join(filepath.Dir(c.ConfigPath), "reviewed-component")
			if err := os.WriteFile(fake, []byte("inert component; never executed"), 0600); err != nil {
				t.Fatal(err)
			}
			wrong := strings.Repeat("0", 64)
			c.PythonSandbox = &process.SandboxConfig{BubblewrapSHA256: wrong, PrlimitSHA256: wrong}
			c.NativeEngines = []engines.CapturedConfig{{Kind: "yara", ExecutableSHA256: wrong, RulesPath: fake, RulesSHA256: wrong}}
			bytes, _ := json.Marshal(c)
			if err := os.WriteFile(c.ConfigPath, bytes, 0600); err != nil {
				t.Fatal(err)
			}
			c.ConfigSHA256, _ = broker.Digest(c.ConfigPath)
			var report *model.Report
			var path string
			var err error
			ctx := context.Background()
			switch mode {
			case "replay":
				report, path, err = Reanalyze(ctx, c, "NOT_OPENED", "NOT_OPENED")
			case "androidqf":
				report, path, err = ImportAndroidQF(ctx, c, "NOT_OPENED", true)
			case "ios":
				report, path, err = ImportIOSBackup(ctx, c, "NOT_OPENED", true)
			}
			if !errors.Is(err, guard.ErrUntrusted) || report == nil || path == "" || report.Host["integrity_persistence"] != "RECORDED_BLOCK" {
				t.Fatal("direct offline failure did not retain stop state", mode, path, err)
			}
			if _, err = vault.Verify(path); err != nil {
				t.Fatal("failed direct workflow lost its complete encrypted inventory", err)
			}
			if New(c).State()["integrity_blocked"] != true {
				t.Fatal("direct CLI boundary did not block a new service")
			}
			if _, _, err = Reanalyze(ctx, c, "NOT_OPENED", "NOT_OPENED"); !errors.Is(err, guard.ErrUntrusted) {
				t.Fatal("next direct workflow bypassed saved stop", err)
			}
		})
	}
}

func TestExternalPersistentStopCancelsOfflineAtCheckpoint(t *testing.T) {
	c := latchTestConfig(t)
	_, _, err := runGuardedOffline(context.Background(), c, "OFFLINE_REANALYSIS", func(ctx context.Context) (*model.Report, string, error) {
		v, err := vault.New(c.EvidenceRoot, c.KeyRoot)
		if err != nil {
			return nil, "", err
		}
		log, err := v.NewAuditLog()
		if err != nil {
			return nil, "", err
		}
		defer log.Close()
		path, _ := integrityLatchPath(c)
		if persistIntegrityLatch(path) != "RECORDED_BLOCK" {
			t.Fatal("fixture could not record sibling stop")
		}
		if err = checkpointOfflineIntegrity(ctx); !errors.Is(err, guard.ErrUntrusted) || ctx.Err() == nil {
			t.Fatal("stage check did not cancel after an external stop", err)
		}
		r := genericOfflineFailure(v, "OFFLINE_REANALYSIS")
		if err = recordOfflineIntegrity(ctx, v, r, log); err != nil {
			t.Fatal(err)
		}
		if r.Host["trust"] != "TAMPERING_SUSPECTED" || r.Host["integrity_persistence"] != "RECORDED_BLOCK" || r.Checks[len(r.Checks)-1].Status != "FAILED" {
			t.Fatal("external stop became a successful runtime check", r)
		}
		if offlineScope(ctx).monitor.Snapshot().FirstViolation != nil {
			t.Fatal("invented component/time attribution for a sibling stop")
		}
		return r, v.Root, guard.ErrUntrusted
	})
	if !errors.Is(err, guard.ErrUntrusted) {
		t.Fatal(err)
	}
}

// The parent live-tamper test invokes this in a fresh OS process after restoring
// the analyzer. No phone or private evidence is involved.
func TestIntegrityLatchRestartProcess(t *testing.T) {
	configPath := os.Getenv("GUARD_LATCH_TEST_CONFIG")
	if configPath == "" {
		return
	}
	bytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err = json.Unmarshal(bytes, &c); err != nil {
		t.Fatal(err)
	}
	c.ConfigPath = configPath
	c.ConfigSHA256, _ = broker.Digest(configPath)
	s := New(c)
	if s.State()["integrity_persistence"] != "RECORDED_BLOCK" {
		t.Fatal("restart lost recorded stop", s.State())
	}
	if _, err = s.Run(context.Background(), "NOT_CONTACTED", true, false); !errors.Is(err, guard.ErrUntrusted) {
		t.Fatal("restart issued acquisition", err)
	}
	casePath := os.Getenv("GUARD_LATCH_TEST_CASE")
	keyPath := os.Getenv("GUARD_LATCH_TEST_KEY")
	if _, err = s.LoadSelectedLogs(context.Background(), casePath, keyPath, s.BeginLogSelection()); err != nil {
		t.Fatal("blocked restart could not inspect retained evidence", err)
	}
	if err = s.ExportLogCase(context.Background(), filepath.Join(filepath.Dir(configPath), "restart-export.zip")); err != nil {
		t.Fatal("blocked restart could not export full retained case", err)
	}
	if s.State()["integrity_blocked"] != true {
		t.Fatal("evidence inspection/export cleared stop")
	}
}

func runLatchRestartProcess(t *testing.T, c Config, casePath, keyPath string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, self, "-test.run=^TestIntegrityLatchRestartProcess$", "-test.v")
	command.Env = append(os.Environ(), "GUARD_LATCH_TEST_CONFIG="+c.ConfigPath, "GUARD_LATCH_TEST_CASE="+casePath, "GUARD_LATCH_TEST_KEY="+keyPath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("restarted process failed: %v\n%s", err, output)
	}
}
