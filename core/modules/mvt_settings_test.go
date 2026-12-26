package modules

import (
	"strings"
	"testing"
)

const sampleProfile = "wifi_defaultap_profile=network={\n    ssid=a=b\n    key_mgmt=test\n    eap=test\n    priority=1\n    vendor_spec_ssid=test\n}"

func TestSecureProfileAdaptation(t *testing.T) {
	raw := "first=1\n" + sampleProfile + "\nlast=2\n" + sampleProfile
	for _, sep := range []string{"\n", "\r\n"} {
		got, n := adaptSecureProfiles(strings.ReplaceAll(raw, "\n", sep))
		if n != 2 || strings.Count(got, "\n") != 3 || !strings.Contains(got, `network={\n    ssid=a=b\n`) || !strings.Contains(got, "\nlast=2") {
			t.Fatal(n, got)
		}
	}
	for _, bad := range []string{sampleProfile[:len(sampleProfile)-1], strings.Replace(sampleProfile, "    eap", "    priority", 1), strings.Replace(sampleProfile, "    eap", "enabled_accessibility_services", 1), strings.Replace(sampleProfile, "a=b", "a\u2028abc=1", 1), "other=" + sampleProfile, sampleProfile + "extra"} {
		if got, n := adaptSecureProfiles(bad); n != 0 || got != bad {
			t.Fatal("ambiguous input rewritten")
		}
	}
}

func TestMVTBootHistory(t *testing.T) {
	first := "[persist.sys.boot.reason.history]: [reboot,boot,123"
	last := "reboot,cold,456]"
	other := "[sys.example]: [value]"
	raw := first + "\r\n" + last + "\r\n" + other
	if s, n := adaptBootHistories(raw); n != 1 || s != first+"\\n"+last+"\r\n"+other {
		t.Fatal(s, n)
	}
	for _, bad := range []string{first + "\n" + other, first + "\ninvalid]", first + "\n" + last[:len(last)-1]} {
		if s, n := adaptBootHistories(bad); n != 0 || s != bad {
			t.Fatal(s, n)
		}
	}
}
