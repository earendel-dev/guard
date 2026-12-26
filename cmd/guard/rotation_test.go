package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/updates"
)

func TestMain(m *testing.M) {
	if os.Getenv("GUARD_ROTATION_CLI_FIXTURE") == "1" {
		if err := run(); err != nil {
			os.Exit(17)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestCLIRotationAcrossSeparateProcesses(t *testing.T) {
	root := t.TempDir()
	store := filepath.Join(root, "store")
	pub, old, _ := ed25519.GenerateKey(rand.Reader)
	nextPub, next, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	write := func(name string, raw []byte) string {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	trust := write("root.pub", []byte(base64.StdEncoding.EncodeToString(pub)))
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	invoke := func(success bool, args ...string) []byte {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, self, args...)
		cmd.Env = append(os.Environ(), "GUARD_ROTATION_CLI_FIXTURE=1")
		out, e := cmd.CombinedOutput()
		if (e == nil) != success {
			t.Fatalf("CLI result mismatch: %v %s", e, out)
		}
		return out
	}
	install := func(key ed25519.PrivateKey, seq uint64, success bool) {
		payload := []byte("synthetic opaque data")
		sum := sha256.Sum256(payload)
		raw, _ := json.Marshal(updates.Metadata{Schema: 1, Sequence: seq, Component: "fixture-rules", Expires: now.Add(time.Hour), SHA256: hex.EncodeToString(sum[:]), License: "CC0-1.0"})
		invoke(success, "-command", "install-update", "-update-root", store, "-component", "fixture-rules", "-trust-key", trust, "-metadata", write("metadata.json", raw), "-signature", write("metadata.sig", []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw)))), "-input", write("payload.bin", payload))
	}
	install(old, 1, true)
	meta, _ := json.Marshal(updates.RotationMetadata{Schema: 1, Component: "fixture-rules", Generation: 1, AfterSequence: 1, PreviousFingerprint: updates.KeyFingerprint(pub), NewPublicKey: base64.StdEncoding.EncodeToString(nextPub), Expires: now.Add(time.Hour)})
	envelope, _ := json.Marshal(updates.Rotation{Metadata: meta, OldSignature: ed25519.Sign(old, meta), NewSignature: ed25519.Sign(next, meta)})
	path := write("rotation.json", envelope)
	args := []string{"-command", "rotate-update-key", "-update-root", store, "-component", "fixture-rules", "-trust-key", trust, "-input", path, "-new-key-fingerprint"}
	invoke(false, append(args, "wrong")...)
	result := invoke(true, append(args, updates.KeyFingerprint(nextPub))...)
	var status map[string]any
	if json.Unmarshal(result, &status) != nil || status["status"] != "KEY_ROTATED" {
		t.Fatal("missing rotation receipt")
	}
	install(old, 2, false)
	install(next, 2, true)
	out := invoke(true, "-command", "update-status", "-update-root", store, "-component", "fixture-rules", "-trust-key", trust)
	if json.Unmarshal(out, &status) != nil || status["sequence"] != float64(2) {
		t.Fatal("rotated CLI restart lost active data")
	}
}
