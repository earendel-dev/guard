package investigation

import (
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/process"
)

func TestRequiredModulesRejectsAbsentOrBlockedClamAV(t *testing.T) {
	var snapshot ReadinessSnapshot
	for _, id := range []string{"adb", "posture", "ioc", "mvt", "apk-signatures", "yara", "yara-x"} {
		snapshot.Engines = append(snapshot.Engines, EngineReadiness{ID: id, State: "FILES_VERIFIED", Reason: "FILES_ONLY"})
	}
	if err := requireVerifiedModules(snapshot); err == nil || !strings.Contains(err.Error(), "clamav (not recorded)") {
		t.Fatalf("removed engine bypassed mandatory module policy: %v", err)
	}
	snapshot.Engines = append(snapshot.Engines, EngineReadiness{ID: "clamav", State: "BLOCKED", Reason: "REVIEW_FILES"})
	if err := requireVerifiedModules(snapshot); err == nil || !strings.Contains(err.Error(), "clamav (REVIEW_FILES)") {
		t.Fatalf("changed antivirus bypassed mandatory module policy: %v", err)
	}
	snapshot.Engines[2] = EngineReadiness{ID: "ioc", State: "PARTIAL", Reason: "DATABASE_AGED"}
	snapshot.Engines[7] = EngineReadiness{ID: "clamav", State: "FILES_VERIFIED", Reason: "FILES_ONLY"}
	if err := requireVerifiedModules(snapshot); err != nil {
		t.Fatal(err)
	}
}

func TestRequiredClamAVPairRejectsRemovedDatabaseAndPin(t *testing.T) {
	c := Config{ClamAVRefresh: &ClamAVRefreshConfig{VendorCertSHA256: strings.Repeat("a", 64)}, NativeEngines: []engines.CapturedConfig{{
		Kind: "clamav", RulesPath: "/reviewed/main.cvd", RulesFormat: "cvd",
		AdditionalRules: []process.NativeRules{{Path: "/reviewed/daily.cld", Format: "cld"}},
	}}}
	if err := requireClamAVPair(c); err != nil {
		t.Fatal(err)
	}
	rule := c.NativeEngines[0].AdditionalRules[0]
	c.NativeEngines[0].AdditionalRules = nil
	if err := requireClamAVPair(c); err == nil {
		t.Fatal("removing the daily database bypassed the protected profile")
	}
	c.NativeEngines[0].AdditionalRules = []process.NativeRules{rule}
	c.ClamAVRefresh = nil
	if err := requireClamAVPair(c); err == nil {
		t.Fatal("removing the vendor certificate pin bypassed the protected profile")
	}
}
