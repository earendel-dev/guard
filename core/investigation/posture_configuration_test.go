package investigation

import (
	"github.com/earendel-dev/guard/core/modules"
	"testing"
)

func TestPostureConfigurationChecksRequirePreservedRead(t *testing.T) {
	response := modules.Response{Configuration: []modules.PostureConfiguration{{
		ID: "android-config-global-package_verifier_enable", Namespace: "global", Key: "package_verifier_enable", State: "DISABLED", Detail: "Synthetic configuration observation",
	}}, NamespaceCoverage: []modules.PostureNamespace{{Namespace: "global", State: "PARTIAL", ParsedEntries: 2, DuplicateKeys: 1, AmbiguousKeys: 1}}}
	for _, hashes := range []map[string]string{{}, {"settings-global": "synthetic-digest"}} {
		checks := postureConfigurationChecks(response, hashes, "synthetic/1")
		if len(checks) != 2 {
			t.Fatal("coverage missing")
		}
		for _, check := range checks {
			if len(hashes) == 0 && (check.Status != "NOT_AVAILABLE" || check.Artifact != "") {
				t.Fatal("missing preserved read became successful", check)
			}
			if len(hashes) > 0 && (check.Artifact != "settings-global.txt" || check.ArtifactSHA256 != hashes["settings-global"]) {
				t.Fatal("check lost its signed original link", check)
			}
		}
		if len(hashes) > 0 && (checks[0].Status != "PARTIAL" || checks[1].Status != "COMPLETED") {
			t.Fatal("namespace coverage was flattened", checks)
		}
	}
}

func TestSensitiveSettingsOverlap(t *testing.T) {
	a := modules.PostureConfiguration{Namespace: "secure", Key: "enabled_notification_listeners", State: "REPORTED", Components: []string{"org.test/.A", "org.test/.B"}}
	b := modules.PostureConfiguration{Namespace: "secure", Key: "always_on_vpn_app", State: "REPORTED", Value: "org.test"}
	run := func(hash string) int {
		return len(overlappingRoles(modules.Response{Configuration: []modules.PostureConfiguration{a, b}}, map[string]string{"settings-secure": hash}))
	}
	if run("digest") != 1 || run("") != 0 {
		t.Fatal("unbound overlap")
	}
	b.State = "INCONCLUSIVE"
	if run("digest") != 0 {
		t.Fatal("ambiguous input")
	}
	b.State = "REPORTED"
	b.Value = "org.test.more"
	if run("digest") != 0 {
		t.Fatal("prefix")
	}
}
