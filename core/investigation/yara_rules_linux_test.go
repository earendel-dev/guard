//go:build linux && amd64

package investigation

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/updates"
)

func TestActualSignedYaraRulesRecoverAndRejectRollback(t *testing.T) {
	archive := os.Getenv("GUARD_TEST_YARAX_RUNTIME")
	if archive == "" {
		if os.Getenv("GUARD_REQUIRE_YARAX") == "1" {
			t.Fatal("the reviewed YARA-X runtime is required")
		}
		t.Skip("the reviewed YARA-X runtime is required")
	}
	ctx := t.Context()
	digest := func(path string) string {
		t.Helper()
		hash, err := integrity.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return hash
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	base := filepath.Join(root, "baseline.yar")
	baseline := []byte(`rule Baseline { strings: $s = "GUARD_BASELINE_FIXTURE" condition: $s }`)
	if err := os.WriteFile(base, baseline, 0600); err != nil {
		t.Fatal(err)
	}
	python, err := filepath.EvalSymlinks("/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs("../../modules/yara_x/analyze.py")
	if err != nil {
		t.Fatal(err)
	}
	previous := engines.CapturedConfig{RulesPath: base, RulesSHA256: digest(base), RulesFormat: "yar",
		Kind: "yara", Version: "4.5.0", Publisher: "Synthetic baseline", License: "CC0-1.0",
		Expires: time.Now().Add(-time.Minute), ExecutableSHA256: digest("/usr/bin/yara")}
	x := previous
	x.Kind, x.Version, x.Python, x.ExecutableSHA256 = "yara-x", engines.ReviewedYaraXVersion, python, digest(python)
	x.Script, x.ScriptSHA256 = script, digest(script)
	x.Runtime = process.PythonRuntime{Archive: archive, SHA256: digest(archive)}
	configPath := filepath.Join(root, "profile.json")
	c := Config{ConfigPath: configPath, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"),
		NativeEngines: []engines.CapturedConfig{previous, x},
		PythonSandbox: &process.SandboxConfig{BubblewrapSHA256: digest("/usr/bin/bwrap"), PrlimitSHA256: digest("/usr/bin/prlimit")},
		YaraRulesUpdate: &YaraRulesUpdateConfig{Publisher: "Synthetic rules publisher", BaselineSHA256: previous.RulesSHA256,
			Source: updates.RemoteSource{Component: "test-yara-rules", PublicKey: pub, AllowedLicenses: []string{"CC0-1.0"}}},
	}
	before, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	c.ConfigSHA256, err = configuration.Save(ctx, configPath, before, "")
	if err != nil {
		t.Fatal(err)
	}
	load := func() Config {
		t.Helper()
		data, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatal(err)
		}
		var c Config
		if err := json.Unmarshal(data, &c); err != nil {
			t.Fatal(err)
		}
		c.ConfigPath, c.ConfigSHA256 = configPath, digest(configPath)
		return c
	}
	packageRules := func(seq uint64, text string) updates.Download {
		t.Helper()
		payload := []byte(text)
		hash := sha256.Sum256(payload)
		metadata, err := json.Marshal(updates.Metadata{Schema: 1, Component: "test-yara-rules", Sequence: seq,
			Expires: time.Now().UTC().Add(time.Hour), SHA256: hex.EncodeToString(hash[:]), License: "CC0-1.0"})
		if err != nil {
			t.Fatal(err)
		}
		return updates.Download{Metadata: metadata, Signature: ed25519.Sign(key, metadata), Payload: payload}
	}
	bad := packageRules(1, `rule Incomplete { condition: }`)
	if _, err := updateYaraRules(ctx, c, &bad, nil); err == nil || digest(configPath) != c.ConfigSHA256 {
		t.Fatal("invalid signed rules changed the active profile", err)
	}
	good := packageRules(1, `rule SignedControl { strings: $s = "GUARD_SIGNED_RULE_FIXTURE" condition: $s }`)
	if result, err := updateYaraRules(ctx, c, &good, nil); err != nil || result.Status != "UPDATED" || result.Sequence != 1 {
		t.Fatalf("rules did not activate: %+v, %v", result, err)
	}
	c = load()
	if err := verifySelectedYaraRules(ctx, c); err != nil {
		t.Fatal(err)
	}
	if _, err := updateYaraRules(ctx, c, &good, nil); !errors.Is(err, updates.ErrRollback) {
		t.Fatal("same sequence installed twice", err)
	}
	if _, err := configuration.Save(ctx, configPath, before, c.ConfigSHA256); err != nil {
		t.Fatal(err)
	}
	if err := verifySelectedYaraRules(ctx, load()); err == nil {
		t.Fatal("protected readiness accepted a configuration behind the signed ledger")
	}
	if result, err := RefreshYaraRules(ctx, load()); err != nil || result.Status != "UPDATED" || result.Sequence != 1 {
		t.Fatalf("pending signed rule selection was not recovered: %+v, %v", result, err)
	}
	c = load()
	if err := verifySelectedYaraRules(ctx, c); err != nil {
		t.Fatal(err)
	}
	first, second := c.NativeEngines[0], c.NativeEngines[1]
	if first.RulesPath != second.RulesPath || first.RulesSHA256 != second.RulesSHA256 ||
		first.RulesSequence != second.RulesSequence || first.Version != previous.Version || second.Version != x.Version || digest(base) != previous.RulesSHA256 {
		t.Fatal("rule activation changed an engine or did not update both rule selections")
	}
	c.YaraRulesUpdate.Source.MetadataURL = "https://example.com/rules.json"
	c.YaraRulesUpdate.Source.SignatureURL = "https://example.com/rules.sig"
	c.YaraRulesUpdate.Source.PayloadURL = "https://example.com/rules.yar"
	withRemote, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := configuration.Save(ctx, configPath, withRemote, c.ConfigSHA256); err != nil {
		t.Fatal(err)
	}
	secondPackage := packageRules(2, `rule Second { strings: $s = "GUARD_SECOND_SIGNED_FIXTURE" condition: $s }`)
	fetcher := &scheduledIOCDownload{head: secondPackage, payload: secondPackage.Payload}
	if result, err := updateYaraRules(ctx, load(), nil, fetcher); err != nil || result.Status != "UPDATED" || result.Sequence != 2 {
		t.Fatalf("approved remotely staged rules did not activate: %+v, %v", result, err)
	}
	if result, err := updateYaraRules(ctx, load(), nil, fetcher); err != nil || result.Status != "UP_TO_DATE" || fetcher.transfers != 1 {
		t.Fatalf("repeated signed header caused a payload transfer: %+v, %v", result, err)
	}
	fetcher.head = good
	if _, err := updateYaraRules(ctx, load(), nil, fetcher); !errors.Is(err, updates.ErrRollback) || fetcher.transfers != 1 {
		t.Fatal("an older signed remote header reached the body stage", err)
	}
}
