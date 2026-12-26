//go:build linux && amd64

package investigation

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/scheduler"
	"github.com/earendel-dev/guard/core/vault"
)

func TestNativeMemoryPolicyBlocksLaunchAndPreservesAdmissionRecord(t *testing.T) {
	root := t.TempDir()
	v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.New(filepath.Join(root, "audit.pending"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	var config Config
	if err = json.Unmarshal([]byte(`{"scheduling":{"mode":"PERFORMANCE","memory_mib":128}}`), &config); err != nil {
		t.Fatal(err)
	}
	config.PythonSandbox = &process.SandboxConfig{}
	config.NativeEngines = []engines.CapturedConfig{{Kind: "yara", Publisher: "Fixture", Version: "1", License: "CC0-1.0", Expires: time.Now().Add(time.Hour)}}
	s := New(config)
	report := &model.Report{Schema: 1, CaseID: v.ID}
	if err = s.analyzeNative(context.Background(), report, v, log, map[string][]byte{"packages.txt": []byte("fixture")}); err != nil {
		t.Fatal(err)
	}
	raw, err := v.ReadVerified("native.scheduling.json")
	if err != nil {
		t.Fatal(err)
	}
	var record struct {
		Trace scheduler.Trace `json:"trace"`
	}
	if err = json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	if record.Trace.Parallel < 1 || record.Trace.Parallel > 2 || record.Trace.Policy.MemoryMiB != 128 {
		t.Fatal("legacy config must retain the memory budget under the new worker cap", record.Trace)
	}
	if len(record.Trace.Results) != 1 || record.Trace.Results[0].Status != "BLOCKED" || !record.Trace.Results[0].Started.IsZero() {
		t.Fatal("oversized worker admitted", record.Trace.Results)
	}
	if _, err = os.Lstat(filepath.Join(v.Root, "yara.analysis.json.sealed")); !os.IsNotExist(err) {
		t.Fatal("unadmitted worker produced a result artifact", err)
	}
	found := false
	for _, check := range report.Checks {
		if check.ID == "yara" {
			found = true
			if check.Status != "BLOCKED" {
				t.Fatal("unadmitted scan marked complete", check)
			}
		}
	}
	if !found {
		t.Fatal("blocked engine omitted from full report")
	}
}

func TestLongClamAVIsScopedToUserSessions(t *testing.T) {
	s := New(Config{NativeEngines: []engines.CapturedConfig{{Kind: "clamav"}}})
	if s.State()["long_clamav"] != false {
		t.Fatal("new sessions should default to standard ClamAV timing")
	}
	if err := s.SetLongClamAV(false); err != nil {
		t.Fatal(err)
	}
	_, _ = s.offlineSession(context.Background(), "OFFLINE_REANALYSIS", func(ctx context.Context) (*model.Report, string, error) {
		if process.LongClamAV(ctx) {
			t.Fatal("user's standard mode was ignored")
		}
		return nil, "", context.Canceled
	})
	if err := s.SetLongClamAV(true); err != nil {
		t.Fatal(err)
	}
	parent := context.Background()
	_, err := s.offlineSession(parent, "OFFLINE_REANALYSIS", func(ctx context.Context) (*model.Report, string, error) {
		if !process.LongClamAV(ctx) || process.LongClamAV(parent) || s.State()["long_clamav"] != true {
			t.Fatal("wrong scope")
		}
		if s.SetLongClamAV(false) == nil {
			t.Fatal("accepted timing change during a scan")
		}
		s.Cancel()
		if ctx.Err() != context.Canceled {
			t.Fatal("cancellation lost")
		}
		return nil, "", ctx.Err()
	})
	if err != context.Canceled || s.SetLongClamAV(false) != nil || s.State()["long_clamav"] != false {
		t.Fatal("could not return to normal timing")
	}
}

func TestClamAVTimingRecordedOnlyForScannerOutcomes(t *testing.T) {
	for _, tc := range []struct {
		tool          string
		extended, ran bool
		want          string
	}{
		{"yara", true, true, ""}, {"clamav", true, false, ""}, {"clamav", true, true, "EXTENDED"}, {"clamav", false, true, "STANDARD"},
	} {
		ctx := context.Background()
		if tc.extended {
			ctx = process.WithLongClamAV(ctx)
		}
		c := model.Check{Tool: tc.tool, Status: "PARTIAL"}
		recordClamAVTiming(ctx, &c, tc.ran)
		if c.ClamAVTiming != tc.want || c.Status != "PARTIAL" {
			t.Fatalf("record %+v", c)
		}
	}
}
