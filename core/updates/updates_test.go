package updates

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestMetadataRejectsAmbiguousOrUnsupportedFields(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	base, _ := json.Marshal(Metadata{Schema: 1, Sequence: 1, Component: "iocs", License: "CC0-1.0", SHA256: fmt.Sprintf("%064x", 0), Expires: time.Now().Add(time.Hour)})
	if _, err := VerifyMetadata(base, ed25519.Sign(key, base), pub, "iocs", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		string(base[:len(base)-1]) + `,"schema":1}`,
		string(base[:len(base)-1]) + `,"\u0073chema":1}`,
		string(base[:len(base)-1]) + `,"unsupported_requirement":true}`,
		string(base) + ` {}`,
	} {
		data := []byte(body)
		if _, err := VerifyMetadata(data, ed25519.Sign(key, data), pub, "iocs", 0, time.Now()); err == nil {
			t.Fatal("ambiguous signed metadata accepted", body)
		}
	}
}

// TestVerification exercises signed metadata, rollback, expiry, identity and payload binding.
func TestVerification(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	payload := []byte("rules")
	hash := sha256.Sum256(payload)
	m := Metadata{1, 2, now.Add(time.Hour), hex.EncodeToString(hash[:]), "CC0-1.0", "test-rules"}
	raw, _ := json.Marshal(m)
	sig := ed25519.Sign(priv, raw)
	if _, e := Verify(raw, payload, sig, pub, "test-rules", 1, now); e != nil {
		t.Fatal(e)
	}
	for _, test := range []struct {
		data, payload, sig []byte
		component          string
		seq                uint64
		now                time.Time
	}{{raw, payload, sig, "wrong", 1, now}, {raw, payload, sig, "test-rules", 2, now}, {raw, payload, sig, "test-rules", 1, now.Add(2 * time.Hour)}, {raw, []byte("evil"), sig, "test-rules", 1, now}, {raw, payload, make([]byte, 64), "test-rules", 1, now}, {[]byte("{}"), payload, sig, "test-rules", 1, now}} {
		if _, e := Verify(test.data, test.payload, test.sig, pub, test.component, test.seq, test.now); e == nil {
			t.Fatal("invalid update accepted")
		}
	}
}
