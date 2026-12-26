package appupdate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/updates"
)

func TestApplicationManifestRequiresPublisherPlatformAndSequence(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := manifest{1, "0.2.0-alpha.1", runtime.GOOS + "/" + runtime.GOARCH, strings.Repeat("b", 40), map[string]receiptFile{}}
	for _, file := range applicationFiles() {
		m.Files[file.name] = receiptFile{strings.Repeat("a", 64), 1048}
	}
	encode := func(m manifest) []byte {
		t.Helper()
		data, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	check := func(payload []byte, sequence, installed uint64, expires time.Time, signatureKey ed25519.PrivateKey) error {
		t.Helper()
		hash := sha256.Sum256(payload)
		signed, err := json.Marshal(updates.Metadata{Schema: 1, Sequence: sequence, Expires: expires,
			SHA256: hex.EncodeToString(hash[:]), License: license, Component: component})
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = verifyManifest(signed, ed25519.Sign(signatureKey, signed), payload, public, installed, time.Now().UTC())
		return err
	}
	valid := encode(m)
	due := time.Now().UTC().Add(time.Hour)
	if err := check(valid, 7, 6, due, private); err != nil {
		t.Fatal(err)
	}
	if err := check(valid, 7, 7, due, private); !errors.Is(err, updates.ErrRollback) {
		t.Fatalf("equal sequence accepted: %v", err)
	}
	if err := check(valid, 7, 6, due.Add(-2*time.Hour), private); !errors.Is(err, updates.ErrExpired) {
		t.Fatalf("expired manifest accepted: %v", err)
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := check(valid, 7, 6, due, other); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("alternate official-looking key accepted: %v", err)
	}
	duplicate := bytes.Replace(valid, []byte(`"schema":1`), []byte(`"schema":1,"schema":1`), 1)
	if err := check(duplicate, 7, 6, due, private); err == nil || !strings.Contains(err.Error(), "canonical") {
		t.Fatalf("ambiguous signed manifest accepted: %v", err)
	}
	m.Platform = "unsupported/unknown"
	if err := check(encode(m), 7, 6, due, private); err == nil || !strings.Contains(err.Error(), "platform") {
		t.Fatalf("different platform accepted: %v", err)
	}
}
