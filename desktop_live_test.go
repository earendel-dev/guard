//go:build desktop

package main

import (
	"testing"

	"github.com/earendel-dev/guard/core/investigation"
)

func TestVolatileSessionDisclosureDoesNotHideConfigurationFailure(t *testing.T) {
	d := &Desktop{configurationError: "synthetic configuration failure"}
	for _, value := range []string{"", "1", "unexpected"} {
		t.Setenv("GUARD_VOLATILE_SESSION", value)
		state := d.Status("")
		if state["volatile_session"] != (value == "1") || state["progress"] != "CONFIGURATION_REQUIRED" || state["error"] != d.configurationError {
			t.Fatalf("incorrect startup disclosure: %+v", state)
		}
	}
}

func TestWindowCloseWaitsForQueuedPhoneCheck(t *testing.T) {
	d := &Desktop{service: investigation.New(investigation.Config{})}
	if d.beforeClose(t.Context()) {
		t.Fatal("idle window cannot close")
	}
	d.phoneCheckActive.Store(true)
	if !d.closeWouldInterrupt() {
		t.Fatal("window could close while a phone check was starting")
	}
	d.phoneCheckActive.Store(false)
	if d.beforeClose(t.Context()) {
		t.Fatal("window cannot close after the phone check finished")
	}
}

func TestExtendedClamAVNeedsConsentBeforePickingSource(t *testing.T) {
	d := &Desktop{service: investigation.New(investigation.Config{})}
	for _, mode := range []string{"FILES", "COPY", "SUPPLEMENT"} {
		if result, err := d.ExtendedClamAV("en", "example", mode, false); err == nil || result != "" || d.service.State()["running"] != false {
			t.Fatalf("started without consent: %s", mode)
		}
	}
}
