package investigation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/guard"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/updates"
	"github.com/earendel-dev/guard/core/vault"
	workers "github.com/earendel-dev/guard/modules"
)

func TestOfflinePeriodicTamperPreservesPrefixAndLatchesService(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "operator.json")
	original := []byte("{\"owner_setting\":true}\n")
	if err := os.WriteFile(configPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	hash, _ := integrity.Digest(configPath)
	c := Config{ConfigPath: configPath, ConfigSHA256: hash, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"), ADB: "MUST_NOT_BE_EXECUTED"}
	service := New(c)
	started := time.Now()
	path, err := service.offlineSession(context.Background(), "OFFLINE_REANALYSIS", func(parent context.Context) (*model.Report, string, error) {
		return runGuardedOffline(parent, c, "OFFLINE_REANALYSIS", func(ctx context.Context) (result *model.Report, resultPath string, resultError error) {
			v, err := vault.New(c.EvidenceRoot, c.KeyRoot)
			if err != nil {
				return nil, "", err
			}
			log, err := v.NewAuditLog()
			if err != nil {
				return nil, v.Root, err
			}
			defer log.Close()
			defer func() {
				finalizeOfflineTamper(ctx, v, log, filepath.Join(v.Root, "audit.pending"), &result, &resultPath, &resultError)
			}()
			if err = v.Put("preserved-original.bin", []byte{0, 255, 128, 1}); err != nil {
				return nil, v.Root, err
			}
			if err = log.Append("preservation", "synthetic original", "COMPLETED"); err != nil {
				return nil, v.Root, err
			}
			if err = os.WriteFile(configPath, []byte("{\"owner_setting\":false}\n"), 0600); err != nil {
				return nil, v.Root, err
			}
			select {
			case <-ctx.Done():
				return nil, v.Root, ctx.Err()
			case <-time.After(10 * time.Second):
				return nil, v.Root, errors.New("periodic guard did not cancel")
			}
		})
	})
	if !errors.Is(err, guard.ErrUntrusted) || time.Since(started) > 9*time.Second {
		t.Fatal("periodic detection failed", err)
	}
	r := service.latest
	if r == nil || r.Conclusion != "INCONCLUSIVE" || r.Host["trust"] != "TAMPERING_SUSPECTED" {
		t.Fatal("lost failure report", r, err)
	}
	opened, err := vault.Open(path, filepath.Join(c.KeyRoot, r.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := opened.ReadVerified("preserved-original.bin")
	if err != nil || !bytes.Equal(data, []byte{0, 255, 128, 1}) {
		t.Fatal("preserved prefix lost", err)
	}
	data, err = opened.ReadVerified("runtime.integrity.json")
	if err != nil {
		t.Fatal(err)
	}
	var snapshot guard.Snapshot
	if json.Unmarshal(data, &snapshot) != nil || snapshot.FirstViolation == nil || snapshot.FirstViolation.Path != configPath || snapshot.LastComplete.IsZero() || snapshot.Attempts < 2 {
		t.Fatal("affected component/time not retained", string(data))
	}
	if err = os.WriteFile(configPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	for _, attempt := range []func() error{
		func() error {
			_, err := service.ReplayCase(context.Background(), "NOT_OPENED", "NOT_OPENED")
			return err
		},
		func() error { _, err := service.ImportAndroidQF(context.Background(), "NOT_OPENED", true); return err },
		func() error { _, err := service.ImportIOSBackup(context.Background(), "NOT_OPENED", true); return err },
		func() error { _, err := service.Devices(context.Background()); return err },
	} {
		if err := attempt(); !errors.Is(err, guard.ErrUntrusted) {
			t.Fatal("restoration cleared service latch", err)
		}
	}
	if service.State()["progress"] != "RUNTIME_REVIEW_REQUIRED" || service.State()["integrity_blocked"] != true {
		t.Fatal("alert hidden")
	}
	if err = service.Export(filepath.Join(root, "complete-available.zip")); err != nil {
		t.Fatal("full export blocked", err)
	}
}

func TestOfflineFinalCheckDetectsReplacementBeforeNextTick(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "operator.json")
	os.WriteFile(path, []byte("{}"), 0600)
	hash, _ := integrity.Digest(path)
	c := Config{ConfigPath: path, ConfigSHA256: hash, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	r, casePath, err := runGuardedOffline(context.Background(), c, "OFFLINE_REANALYSIS", func(ctx context.Context) (*model.Report, string, error) {
		v, err := vault.New(c.EvidenceRoot, c.KeyRoot)
		if err != nil {
			return nil, "", err
		}
		log, err := v.NewAuditLog()
		if err != nil {
			return nil, v.Root, err
		}
		defer log.Close()
		r := genericOfflineFailure(v, "test")
		if err = os.Rename(path, path+".old"); err != nil {
			return nil, v.Root, err
		}
		if err = os.WriteFile(path, []byte("{}"), 0600); err != nil {
			return nil, v.Root, err
		}
		if err = finalizeOffline(ctx, v, r, log, filepath.Join(v.Root, "audit.pending")); err != nil {
			return nil, v.Root, err
		}
		return r, v.Root, nil
	})
	if !errors.Is(err, guard.ErrUntrusted) || r == nil || casePath == "" {
		t.Fatal("final check missed same-byte substitution", err)
	}
	if _, err = vault.Verify(casePath); err != nil {
		t.Fatal("same-byte failure not exportable", err)
	}
}

func TestOfflineOwnerCancellationDoesNotLatchIntegrity(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ctx, scope := beginOfflineIntegrity(ctx, Config{}, "OFFLINE_REANALYSIS")
	if scope.baselineError != nil {
		t.Fatal(scope.baselineError)
	}
	cancel()
	<-ctx.Done()
	scope.stopAndCheck()
	if scope.tampered.Load() || scope.monitor.Snapshot().FirstViolation != nil {
		t.Fatal("owner cancellation became tampering")
	}
	scope.cancel()
	called := false
	if _, _, err := runGuardedOffline(ctx, Config{}, "OFFLINE_REANALYSIS", func(context.Context) (*model.Report, string, error) { called = true; return nil, "", nil }); !errors.Is(err, context.Canceled) || called {
		t.Fatal("cancelled workflow began", err)
	}
}

func TestOfflinePinSelectionExcludesUnusedDeviceAndPostureComponents(t *testing.T) {
	c := Config{ADB: "MUST_NOT_BE_READ", ADBSHA256: strings.Repeat("0", 64), Python: "NOT_USED", PostureScript: "NOT_USED"}
	pins, err := offlinePins(context.Background(), c, "OFFLINE_REANALYSIS")
	if err != nil || len(pins) != 1 {
		t.Fatal("unused device/tool component enrolled", pins, err)
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		c.PythonSandbox = &process.SandboxConfig{}
		c.NativeEngines = []engines.CapturedConfig{{Kind: "yara", RulesPath: "FOREIGN_UNAVAILABLE_PATH"}}
		pins, err = offlinePins(context.Background(), c, "OFFLINE_REANALYSIS")
		if err != nil || len(pins) != 1 {
			t.Fatal("unsupported external profile misclassified as tampering", pins, err)
		}
	}
}

func TestOfflineSamsungPinsIncludeAPKVerifierWithoutMVT(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("offline engine profile requires Linux amd64")
	}
	worker, err := workers.Digest("apk-signatures")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	c := Config{Python: "python", PythonSHA256: "python-pin", PythonSandbox: &process.SandboxConfig{},
		IOC: &IOCConfig{Script: "ioc-worker", SHA256: "ioc-pin"},
		APKSignatures: &modules.APKSignatureConfig{Script: filepath.Join(root, "apk-verifier"), SHA256: worker,
			Runtime: process.PythonRuntime{Archive: filepath.Join(root, "apk-runtime"), SHA256: "runtime-pin"}},
		MVT: &modules.MVTConfig{Script: "unused-mvt", Runtime: process.PythonRuntime{Archive: "unused-mvt-runtime"}}}
	pins, err := offlinePins(t.Context(), c, "IMPORTING_SAMSUNG_BACKUP")
	if err != nil {
		t.Fatal(err)
	}
	for name, digest := range map[string]string{c.Python: c.PythonSHA256, c.IOC.Script: c.IOC.SHA256,
		c.APKSignatures.Script: worker, c.APKSignatures.Runtime.Archive: c.APKSignatures.Runtime.SHA256} {
		if pins[name] != digest {
			t.Fatalf("missing Samsung analysis pin for %s", name)
		}
	}
	for _, name := range []string{c.MVT.Script, c.MVT.Runtime.Archive} {
		if _, present := pins[name]; present {
			t.Fatalf("unused Samsung component enrolled: %s", name)
		}
	}
}

func TestOfflinePreflightFailureCannotCreateOutputInsideOriginalSource(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "original")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(source, "original.bin")
	if err := os.WriteFile(marker, []byte("must stay unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, destination := range []string{source, filepath.Join(source, "nested")} {
		for _, keys := range []bool{false, true} {
			c := Config{EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"), PythonSandbox: &process.SandboxConfig{}}
			if keys {
				c.KeyRoot = destination
			} else {
				c.EvidenceRoot = destination
			}
			if _, _, err := Reanalyze(context.Background(), c, source, "NOT_OPENED"); err == nil {
				t.Fatal("unsafe failed-case output admitted")
			}
		}
	}
	entries, err := os.ReadDir(source)
	if err != nil || len(entries) != 1 || entries[0].Name() != "original.bin" {
		t.Fatal("failure case modified original source", entries, err)
	}
	data, err := os.ReadFile(marker)
	if err != nil || string(data) != "must stay unchanged" {
		t.Fatal("source bytes changed", err)
	}
}

func requireHealthyOfflineIntegrity(t *testing.T, v *vault.Vault, paths ...string) guard.Snapshot {
	t.Helper()
	raw, err := v.ReadVerified("runtime.integrity.json")
	if err != nil {
		t.Fatal(err)
	}
	var snapshot guard.Snapshot
	if json.Unmarshal(raw, &snapshot) != nil || snapshot.FirstViolation != nil || snapshot.LastComplete.IsZero() || snapshot.Attempts < 2 {
		t.Fatal("healthy offline integrity record missing", string(raw))
	}
	if runtime.GOOS == "linux" && (snapshot.Events.Backend != "LINUX_INOTIFY" || snapshot.Events.Status != "STOPPED" || snapshot.Events.Files != len(snapshot.Observations) || snapshot.Events.Stopped.IsZero()) {
		t.Fatal("healthy workflow omitted its actual notification coverage", string(raw))
	}
	for _, path := range paths {
		found := false
		for _, row := range snapshot.Observations {
			if row.Path == path && row.Status == "UNCHANGED_WITHIN_SAMPLES" {
				found = true
			}
		}
		if !found {
			t.Fatal("enrolled component absent from integrity record", path)
		}
	}
	raw, err = v.ReadVerified("report.json")
	if err != nil {
		t.Fatal(err)
	}
	var report model.Report
	if err = json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, check := range report.Checks {
		if check.ID == "runtime-file-integrity" {
			count++
			if check.Status != "COMPLETED" {
				t.Fatal("healthy scoped integrity check not completed", check)
			}
		}
	}
	if count != 1 {
		t.Fatal("missing/duplicate offline integrity claim", count)
	}
	return snapshot
}

func TestOfflineRejectedBaselineFinalizesAllPublicWorkflowsWithoutOpeningSource(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("enrolled external engine profiles require Linux amd64; unsupported platforms are not tampering")
	}
	for _, mode := range []string{"replay", "androidqf", "ios"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			fake := filepath.Join(root, "reviewed-component")
			if err := os.WriteFile(fake, []byte("unchanged synthetic"), 0600); err != nil {
				t.Fatal(err)
			}
			c := Config{EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"), PythonSandbox: &process.SandboxConfig{BubblewrapSHA256: strings.Repeat("0", 64), PrlimitSHA256: strings.Repeat("0", 64)}, NativeEngines: []engines.CapturedConfig{{Kind: "yara", ExecutableSHA256: strings.Repeat("0", 64), RulesPath: fake, RulesSHA256: strings.Repeat("0", 64)}}}
			s := New(c)
			var path string
			var err error
			switch mode {
			case "replay":
				path, err = s.ReplayCase(context.Background(), "SOURCE_MUST_NOT_BE_OPENED", "KEY_MUST_NOT_BE_OPENED")
			case "androidqf":
				path, err = s.ImportAndroidQF(context.Background(), "SOURCE_MUST_NOT_BE_OPENED", true)
			case "ios":
				path, err = s.ImportIOSBackup(context.Background(), "SOURCE_MUST_NOT_BE_OPENED", true)
			}
			if !errors.Is(err, guard.ErrUntrusted) || path == "" || s.latest == nil || !s.tamperBlocked {
				t.Fatal("baseline rejection disappeared", path, err)
			}
			if _, err = vault.Verify(path); err != nil {
				t.Fatal("failed preflight not verifiable", err)
			}
			if err = s.Export(filepath.Join(root, "failed-preflight.zip")); err != nil {
				t.Fatal("failed preflight not exportable", err)
			}
		})
	}
}

func TestOfflineAcceptedIOCLeaseAndPinsLastUntilWorkflowFinishes(t *testing.T) {
	root := t.TempDir()
	c := Config{IOC: syntheticIOC(t, filepath.Join(root, "ioc"))}
	public, err := base64.StdEncoding.DecodeString(c.IOC.Database.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	store, err := updates.OpenStore(context.Background(), c.IOC.Database.StoreRoot, map[string]ed25519.PublicKey{c.IOC.Database.Component: public})
	if err != nil {
		t.Fatal(err)
	}
	var acceptedMetadata, acceptedRaw, acceptedSignature []byte
	_, _, err = runGuardedOffline(context.Background(), c, "OFFLINE_REANALYSIS", func(ctx context.Context) (*model.Report, string, error) {
		loaded, release, err := loadHeldIOC(ctx, c.IOC.Database)
		if err != nil {
			return nil, "", err
		}
		release() // the offline scope owns the actual release until final verification
		acceptedMetadata, acceptedRaw, acceptedSignature = loaded.Activation.Metadata, loaded.Raw, loaded.Activation.Signature
		probe, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if _, err := store.Install(probe, c.IOC.Database.Component, acceptedMetadata, acceptedRaw, acceptedSignature, time.Now()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("exclusive activation was not held until final verification", err)
		}
		scope := offlineScope(ctx)
		blob := filepath.Join(c.IOC.Database.StoreRoot, "blob-"+loaded.Activation.SHA256+".bin")
		found := false
		for _, row := range scope.monitor.Snapshot().Observations {
			if row.Path == blob && row.ExpectedSHA256 == loaded.Activation.SHA256 {
				found = true
			}
		}
		if !found {
			t.Fatal("accepted signed payload absent from monitor")
		}
		return nil, "", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	probe, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := store.Install(probe, c.IOC.Database.Component, acceptedMetadata, acceptedRaw, acceptedSignature, time.Now()); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expected ordinary rollback rejection after lease release", err)
	}
}
