package database

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/earendel-dev/guard/core/updates"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSignedIOCHealth validates publisher enrollment and independently configured freshness.
func TestSignedIOCHealth(t *testing.T) {
	now := time.Now().UTC()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	bundle := json.RawMessage(`{"type":"bundle","objects":[]}`)
	hash := sha256.Sum256(bundle)
	source := Source{ID: "fixture-iocs", Publisher: "synthetic-publisher", Version: "fixture-1", License: "CC0-1.0", SHA256: hex.EncodeToString(hash[:]), Updated: now, AgingHours: 999999, StaleHours: 9999999, ExpiryHours: 99999999, SignatureValid: false}
	pack := IOCPackage{Schema: 1, Source: source, Bundle: bundle}
	payload, _ := json.Marshal(pack)
	payloadHash := sha256.Sum256(payload)
	metadata, _ := json.Marshal(updates.Metadata{Schema: 1, Sequence: 1, Expires: now.Add(7 * 24 * time.Hour), SHA256: hex.EncodeToString(payloadHash[:]), License: "CC0-1.0", Component: "fixture-iocs"})
	root := filepath.Join(t.TempDir(), "source")
	store, e := updates.OpenStore(context.Background(), root, map[string]ed25519.PublicKey{"fixture-iocs": pub})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = store.Install(context.Background(), "fixture-iocs", metadata, payload, ed25519.Sign(key, metadata), now); e != nil {
		t.Fatal(e)
	}
	entry := RegistryEntry{Component: "fixture-iocs", Publisher: "synthetic-publisher", PublicKey: base64.StdEncoding.EncodeToString(pub), StoreRoot: root, AgingHours: 12, StaleHours: 24, ExpiryHours: 48}
	for _, test := range []struct {
		hours   int
		want    string
		blocked bool
	}{{0, "CURRENT", false}, {13, "AGING", false}, {25, "STALE", false}, {49, "EXPIRED", true}} {
		loaded, e := LoadIOC(context.Background(), entry, now.Add(time.Duration(test.hours)*time.Hour))
		if (e != nil) != test.blocked || loaded.Health != test.want {
			t.Fatal(test, loaded.Health, e)
		}
		if !loaded.Package.Source.SignatureValid {
			t.Fatal("verified source not derived from actual signature")
		}
	}
	entry.Publisher = "unreviewed-publisher"
	if _, e = LoadIOC(context.Background(), entry, now); e == nil {
		t.Fatal("publisher identity changed silently")
	}
	entry.Publisher = "synthetic-publisher"
	entry.PublicKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, e = LoadIOC(context.Background(), entry, now); e == nil {
		t.Fatal("untrusted signing key accepted")
	}
}

func TestReviewedIOCFreshnessKeepsOldestCollectionDate(t *testing.T) {
	now := time.Now().UTC()
	old := now.Add(-90 * 24 * time.Hour)
	collection := IOCCollection{Campaign: "Fixture", Repository: "fixture/indicators",
		Revision: strings.Repeat("a", 40), SHA256: strings.Repeat("b", 64), License: "MIT", Indicators: 1, Updated: old}
	recent := collection
	recent.Updated = now.Add(-time.Hour)
	review := &IOCReview{Reviewed: now, Collections: []IOCCollection{recent, collection}}
	if !validIOCReview(review, old, now) || validIOCReview(review, recent.Updated, now) {
		t.Fatal("a recent collection reset the age of historical indicators")
	}
	review.Collections[0].Updated = now.Add(time.Hour)
	if validIOCReview(review, old, now) {
		t.Fatal("a collection dated after its review was accepted")
	}
}
