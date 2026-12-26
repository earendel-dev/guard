package investigation

import (
	"testing"

	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/scheduler"
)

func TestKnownCasePollingDoesNotResendOrInheritReport(t *testing.T) {
	s := New(Config{})
	s.latest = &model.Report{CaseID: "first-finalized-case", Schema: 1}
	s.casePath = "owner-selected-case"
	first := s.StateSince("")
	if first["report"] != s.latest || first["has_report"] != true {
		t.Fatal("initial complete report omitted")
	}
	repeat := s.StateSince("first-finalized-case")
	if _, exists := repeat["report"]; exists {
		t.Fatal("immutable report retransmitted during progress poll")
	}
	if repeat["case_id"] != "first-finalized-case" || repeat["has_report"] != true {
		t.Fatal("unchanged-report identity missing")
	}
	s.latest = nil
	s.running = true
	starting := s.StateSince("first-finalized-case")
	if starting["has_report"] != false || starting["case_id"] != "" || starting["report"] != nil {
		t.Fatal("prior case report inherited by a new session")
	}
	s.latest = &model.Report{CaseID: "second-finalized-case", Schema: 1}
	s.running = false
	next := s.StateSince("first-finalized-case")
	if next["report"] != s.latest {
		t.Fatal("new case complete report omitted")
	}
}

func TestAPKProgressIsScopedToActiveCollection(t *testing.T) {
	s := New(Config{})
	s.running = true
	s.apkProgress(2, 7)
	state := s.State()
	if state["progress"] != "ACQUISITION_APK" || state["apk_package_number"] != 2 || state["apk_package_total"] != 7 {
		t.Fatalf("active APK progress missing: %+v", state)
	}
	s.progressTo("ANALYSIS")
	if _, exists := s.State()["apk_package_number"]; exists {
		t.Fatal("another phase inherited APK progress")
	}
	s.nativeFileProgress(2, 7)
	state = s.State()
	if state["progress"] != "ANALYSIS_NATIVE_SCHEDULED" || state["native_file_completed"] != 2 || state["native_file_total"] != 7 {
		t.Fatalf("native scan progress missing: %+v", state)
	}
	s.progressTo("FINISHED")
	if _, exists := s.State()["native_file_completed"]; exists {
		t.Fatal("finished session inherited native file progress")
	}
}

func TestServiceBusyUntilCancellationFinishes(t *testing.T) {
	s := New(Config{})
	_, finish, err := s.sourceTask(t.Context(), "EXPORTING_CASE", false)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Busy() {
		t.Fatal("an active export was reported as idle")
	}
	s.Cancel()
	if !s.Busy() {
		t.Fatal("requesting cancellation allowed close before cleanup")
	}
	finish()
	if s.Busy() {
		t.Fatal("a completed operation was reported as busy")
	}
}

func TestNativeCapacityProgressIsSessionScoped(t *testing.T) {
	s := New(Config{})
	s.running = true
	s.nativeAdmissionProgress(scheduler.Decision{Kind: "OBSERVATION", Snapshot: &scheduler.Snapshot{AvailableMemoryMiB: 700}})
	s.nativeAdmissionProgress(scheduler.Decision{Kind: "DEFERRED", Pending: 2})
	if current := s.State(); current["native_active"] != 0 || current["native_available_mib"] != 700 || current["progress"] != "RESOURCE_BACKPRESSURE_NATIVE" {
		t.Fatal(current)
	}
	s.nativeAdmissionProgress(scheduler.Decision{Kind: "ADMITTED", Running: 1, Snapshot: &scheduler.Snapshot{AvailableMemoryMiB: 4300}})
	if current := s.State(); current["native_active"] != 1 || current["native_available_mib"] != 4300 {
		t.Fatal(current)
	}
	s.nativeAdmissionProgress(scheduler.Decision{Kind: "FINISHED"})
	if _, ok := s.State()["native_available_mib"]; ok {
		t.Fatal("stale memory in finished batch")
	}
}

func TestEngineProgressIsDetachedAndScoped(t *testing.T) {
	s := New(Config{NativeEngines: []engines.CapturedConfig{{Kind: "clamav"}, {Kind: "yara"}}})
	s.running = true
	s.nativeFileProgress(0, 3)
	s.engineProgress("yara", []engines.ArtifactScan{{Status: "COMPLETED"}, {Status: "PARTIAL"}, {Status: "FAILED"}})
	s.progressTo("RESOURCE_BACKPRESSURE_NATIVE")
	p := s.State()["native_outcomes"].(map[string]EngineProgress)
	if len(p) != 2 || p["yara"] != (EngineProgress{1, 1}) || p["clamav"] != (EngineProgress{}) {
		t.Fatal(p)
	}
	delete(p, "yara")
	if len(s.State()["native_outcomes"].(map[string]EngineProgress)) != 2 {
		t.Fatal("shared mutable state")
	}
	s.progressTo("FINISHED")
	if s.State()["native_outcomes"] != nil {
		t.Fatal("stale progress")
	}
}
