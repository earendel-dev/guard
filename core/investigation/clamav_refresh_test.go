package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/process"
)

func TestClamAVRefreshParsesVerifiedVendorBuild(t *testing.T) {
	data := "Build time: 03 Dec 2026 06:26 +0000\nVersion: 28200\nVerification OK.\n"
	info, err := parseClamDatabase(data)
	want := time.Date(2026, 12, 3, 6, 26, 0, 0, time.UTC)
	if err != nil || info.version != 28200 || !info.built.Equal(want) {
		t.Fatalf("version or time lost: %+v, %v", info, err)
	}
	for _, bad := range []string{"", "Version: 28200\nVerification OK.\n", "Build time: 03 Dec 2026 06:26 +0000\nVersion: 28200\n"} {
		if _, err := parseClamDatabase(bad); err == nil {
			t.Fatal("accepted incomplete vendor metadata")
		}
	}
}

func TestClamVendorRulesAcceptOnlyExplicitSignedDatabaseKinds(t *testing.T) {
	c := engines.CapturedConfig{RulesPath: "/expected/main.cvd", RulesFormat: "cvd",
		AdditionalRules: []process.NativeRules{{Path: "/expected/daily.cld", Format: "cld"}}}
	if _, err := clamVendorRules(c); err != nil {
		t.Fatal(err)
	}
	c.AdditionalRules = append(c.AdditionalRules, process.NativeRules{Path: "/expected/bytecode.cvd", Format: "cvd"})
	if _, err := clamVendorRules(c); err == nil {
		t.Fatal("accepted bytecode without the vendor runtime")
	}
	c.ClamAVRuntime = "/reviewed/runtime"
	if got, err := clamVendorRules(c); err != nil || len(got) != 3 {
		t.Fatalf("could not load the complete vendor set: %v, %v", got, err)
	}
	c.AdditionalRules = append(c.AdditionalRules, process.NativeRules{Path: "/duplicate/bytecode.cld", Format: "cld"})
	if _, err := clamVendorRules(c); err == nil {
		t.Fatal("accepted duplicate bytecode database")
	}
	c.AdditionalRules[2] = process.NativeRules{Path: "/unreviewed/custom.cbc", Format: "cbc"}
	if _, err := clamVendorRules(c); err == nil {
		t.Fatal("accepted raw custom bytecode")
	}
}

func TestClamAVRefreshPreservesUnrelatedConfigurationAndRejectsStaleWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	before := []byte(`{"private_setting":[1,2],"native_engines":[{"kind":"yara","future":false},{"kind":"clamav","future":"preserved","rules_path":"previous"}]}`)
	hash, err := configuration.Save(t.Context(), path, before, "")
	if err != nil {
		t.Fatal(err)
	}
	c := Config{ConfigPath: path, ConfigSHA256: hash}
	engine := engines.CapturedConfig{RulesPath: "next", Version: "1.5.4; main 63, daily 28200"}
	if err := persistClamEnrollment(t.Context(), c, 1, engine); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Extra   []int            `json:"private_setting"`
		Engines []map[string]any `json:"native_engines"`
	}
	if json.Unmarshal(data, &config) != nil || len(config.Engines) != 2 || len(config.Extra) != 2 ||
		config.Engines[0]["future"] != false || config.Engines[1]["future"] != "preserved" || config.Engines[1]["rules_path"] != "next" {
		t.Fatalf("activation changed unrelated owner settings: %s", data)
	}
	if err := persistClamEnrollment(t.Context(), c, 1, engine); err == nil {
		t.Fatal("stale scheduled writer was accepted")
	}
	if hash != fmt.Sprintf("%x", sha256.Sum256(before)) {
		t.Fatal("configuration source identity did not match")
	}
}

func TestClamMobileSupplements(t *testing.T) {
	root := t.TempDir()
	c := engines.CapturedConfig{RulesPath: filepath.Join(root, "main.cvd"), RulesFormat: "cvd", AdditionalRules: []process.NativeRules{{Path: filepath.Join(root, "daily.cvd"), Format: "cvd"}}}
	for name, digest := range map[string]string{
		"amnesty": "a6ce637d662f6180306d1f8661ae48ca1efee9cec81863cca8aa56fb6246075f",
		"mvt":     "895c72a0f9b297ac20b54106669030f91865990d72d77551c566a00b03c926cb",
		"echap":   "b62edb8681924f6a16eb055685bb788e96b000111e291b13825c08215c70251e",
	} {
		c.AdditionalRules = append(c.AdditionalRules, process.NativeRules{Path: filepath.Join(root, "mobile-"+name+".hsb"), Format: "hsb", SHA256: digest})
	}
	got, err := clamVendorRules(c)
	if err != nil || len(got) != 2 || got["daily"].Format != "cvd" {
		t.Fatal("mobile hashes must stay outside vendor refresh", err)
	}
	for _, mutate := range []func(*engines.CapturedConfig){
		func(e *engines.CapturedConfig) { e.AdditionalRules = e.AdditionalRules[1:] },
		func(e *engines.CapturedConfig) { e.AdditionalRules = e.AdditionalRules[:3] },
		func(e *engines.CapturedConfig) { e.AdditionalRules[1] = e.AdditionalRules[2] },
		func(e *engines.CapturedConfig) { e.AdditionalRules[1].SHA256 = e.AdditionalRules[2].SHA256 },
		func(e *engines.CapturedConfig) { e.AdditionalRules[1].Path = filepath.Join(root, "unreviewed.hsb") },
		func(e *engines.CapturedConfig) { e.AdditionalRules[1].Path = filepath.Base(e.AdditionalRules[1].Path) },
		func(e *engines.CapturedConfig) { e.RulesFormat = "hsb" },
	} {
		bad := c
		bad.AdditionalRules = append([]process.NativeRules(nil), c.AdditionalRules...)
		mutate(&bad)
		if _, err := clamVendorRules(bad); err == nil {
			t.Fatal("accepted invalid mobile supplement configuration")
		}
	}
}
