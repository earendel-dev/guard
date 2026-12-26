package intelligence

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/updates"
)

func fixtureSource(t *testing.T) (ManagedSource, ed25519.PrivateKey) {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	d := Descriptor{Schema: 1, Kind: "stix2-ioc", Component: "fixture-iocs", Publisher: "Synthetic publisher", PublicKey: base64.StdEncoding.EncodeToString(pub), Licenses: []string{"CC0-1.0"}, AgingHours: 12, StaleHours: 24, ExpiryHours: 48, Remote: &Endpoints{"https://example.com/metadata", "https://example.com/signature", "https://example.com/payload"}}
	raw, _ := json.Marshal(d)
	proposal, err := Review(raw)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "source")
	if _, err = Enroll(context.Background(), proposal, "", root); err == nil {
		t.Fatal("unconfirmed source key accepted")
	}
	source, err := Enroll(context.Background(), proposal, proposal.Fingerprint, root)
	if err != nil {
		t.Fatal(err)
	}
	return source, key
}

func fixturePackage(t *testing.T, source ManagedSource, key ed25519.PrivateKey, seq uint64, mutate func(*database.IOCPackage)) updates.Download {
	t.Helper()
	now := time.Now().UTC().Add(-time.Minute)
	bundle := json.RawMessage(`{"type":"bundle","objects":[]}`)
	sum := sha256.Sum256(bundle)
	pack := database.IOCPackage{Schema: 1, Source: database.Source{ID: source.Registry.Component, Publisher: source.Registry.Publisher, Version: "fixture", License: "CC0-1.0", Updated: now, SHA256: hex.EncodeToString(sum[:])}, Bundle: bundle}
	if mutate != nil {
		mutate(&pack)
	}
	raw, _ := json.Marshal(pack)
	sum = sha256.Sum256(raw)
	meta := updates.Metadata{Schema: 1, Sequence: seq, Component: source.Registry.Component, License: pack.Source.License, SHA256: hex.EncodeToString(sum[:]), Expires: now.Add(72 * time.Hour)}
	encoded, _ := json.Marshal(meta)
	return updates.Download{Metadata: encoded, Signature: ed25519.Sign(key, encoded), Payload: raw, Verified: meta}
}

type stubDownload struct {
	download      updates.Download
	payloadResult *updates.Download
	err           error
	payloads      int
}

func (s *stubDownload) FetchMetadata(context.Context, updates.RemoteSource, uint64, time.Time) (updates.Download, error) {
	return s.download, s.err
}
func (s *stubDownload) FetchPayload(_ context.Context, _ updates.RemoteSource, head updates.Download, _ uint64, _ time.Time) (updates.Download, error) {
	s.payloads++
	if s.payloadResult != nil {
		copy(head.Metadata, s.payloadResult.Metadata)
		copy(head.Signature, s.payloadResult.Signature)
		return *s.payloadResult, s.err
	}
	return s.download, s.err
}

func TestSourceReviewRejectsCapabilitiesAndUnsafeEndpoints(t *testing.T) {
	source, _ := fixtureSource(t)
	d := Descriptor{Schema: 1, Kind: "stix2-ioc", Component: "fixture", Publisher: "Fixture", PublicKey: source.Registry.PublicKey, Licenses: []string{"CC0-1.0"}, AgingHours: 1, StaleHours: 2, ExpiryHours: 3}
	valid, _ := json.Marshal(d)
	for _, bad := range []string{strings.Replace(string(valid), `"schema":1`, `"schema":1,"sch\u0065ma":1`, 1), strings.Replace(string(valid), `"publisher":"Fixture"`, `"publisher":"Fake\u202ePublisher"`, 1)} {
		if _, err := Review([]byte(bad)); err == nil {
			t.Fatal("ambiguous/spoofed source identity accepted")
		}
	}
	for _, extra := range []string{`,"script":"/bin/sh"`, `,"store_root":"/tmp/elsewhere"`, `,"arguments":["execute"]`} {
		raw := `{"schema":1,"kind":"stix2-ioc","component":"fixture","publisher":"Fixture","public_key":"` + source.Registry.PublicKey + `","licenses":["CC0-1.0"],"aging_hours":1,"stale_hours":2,"expiry_hours":3,"interval_hours":24` + extra + `}`
		if _, err := Review([]byte(raw)); err == nil {
			t.Fatal("descriptor selected local capability", extra)
		}
	}
	p := Proposal{Descriptor: Descriptor{Schema: 1, Kind: "stix2-ioc", Component: "fixture", Publisher: "Fixture", PublicKey: source.Registry.PublicKey, Licenses: []string{"CC0-1.0"}, AgingHours: 1, StaleHours: 2, ExpiryHours: 3, Remote: &Endpoints{"http://example.com/meta", "https://example.com/sig", "https://example.com/blob"}}}
	raw, _ := json.Marshal(p.Descriptor)
	if _, err := Review(raw); err == nil {
		t.Fatal("insecure network source accepted")
	}
	d.LegacyIntervalHours = 24
	raw, _ = json.Marshal(d)
	if proposal, err := Review(raw); err != nil || proposal.Descriptor.Component != d.Component {
		t.Fatal("valid legacy descriptor could not be reviewed", err)
	}
}

func TestValidatedActivationAndFailurePreserveHighestSequence(t *testing.T) {
	ctx := context.Background()
	source, key := fixtureSource(t)
	now := time.Now().UTC()
	if health := Probe(ctx, source, now); health.DataHealth != "NOT_AVAILABLE" || health.BundleObjects != nil {
		t.Fatal(health)
	}
	first := fixturePackage(t, source, key, 1, nil)
	if _, err := Install(ctx, source, first.Metadata, first.Payload, first.Signature, now); err != nil {
		t.Fatal(err)
	}
	health := Probe(ctx, source, now)
	if health.DataHealth != "CURRENT" || health.Sequence != 1 {
		t.Fatal(health)
	}
	if health.BundleObjects == nil || *health.BundleObjects != 0 || health.AgingHours != 12 || health.StaleHours != 24 || health.ExpiryHours != 48 ||
		len(health.ApprovedLicenses) != 1 || health.ApprovedLicenses[0] != "CC0-1.0" || health.License != "CC0-1.0" {
		t.Fatal("verified empty bundle or reviewed source policy missing", health)
	}
	cases := []func(*database.IOCPackage){
		func(p *database.IOCPackage) { p.Source.Publisher = "Other publisher" },
		func(p *database.IOCPackage) { p.Source.License = "unapproved" },
		func(p *database.IOCPackage) { p.Source.SHA256 = "wrong" },
		func(p *database.IOCPackage) {
			p.Source.Updated = now.Add(-72 * time.Hour)
			p.Source.SignatureValid = true
			p.Source.ExpiryHours = 100000
		},
	}
	for _, change := range cases {
		bad := fixturePackage(t, source, key, 2, change)
		if _, err := Install(ctx, source, bad.Metadata, bad.Payload, bad.Signature, now); err == nil {
			t.Fatal("invalid IOC advanced persistent state")
		}
		if got := Probe(ctx, source, now); got.Sequence != 1 || got.DataHealth != "CURRENT" {
			t.Fatal("old verified data lost", got)
		}
	}
	next := fixturePackage(t, source, key, 2, nil)
	if _, err := Install(ctx, source, next.Metadata, next.Payload, next.Signature, now); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(ctx, source, first.Metadata, first.Payload, first.Signature, now); !errors.Is(err, updates.ErrRollback) {
		t.Fatal("rollback accepted", err)
	}
	if got := Probe(ctx, source, now.Add(73*time.Hour)); got.DataHealth != "EXPIRED" {
		t.Fatal(got)
	}
}

func TestRefreshAvoidsRepeatedPayloadAndRetainsDataOnNetworkFailure(t *testing.T) {
	ctx := context.Background()
	source, key := fixtureSource(t)
	now := time.Now().UTC()
	fetcher := &stubDownload{download: fixturePackage(t, source, key, 1, nil)}
	status, err := Refresh(ctx, source, fetcher, now)
	if err != nil || status.Status != "UPDATED" || fetcher.payloads != 1 {
		t.Fatal(status, err, fetcher.payloads)
	}
	status, err = Refresh(ctx, source, fetcher, now)
	if err != nil || status.Status != "UP_TO_DATE" || fetcher.payloads != 1 {
		t.Fatal("unchanged source downloaded again", status, err)
	}
	fetcher.err = errors.New("synthetic network failure")
	status, err = Refresh(ctx, source, fetcher, now)
	if err == nil || status.Status != "UPDATE_FAILED" {
		t.Fatal(status, err)
	}
	got := Probe(ctx, source, now)
	if got.Sequence != 1 || got.DataHealth != "CURRENT" || got.LastUpdate.Status != "UPDATE_FAILED" {
		t.Fatal("failed update hid previous verified data", got)
	}
	if got.LastUpdate.LastSuccessfulDownload.IsZero() || got.LastUpdate.LastFailedUpdate.IsZero() || got.SignatureStatus != "VERIFIED" || got.PayloadSHA256 == "" || got.LastIntegrityVerification.IsZero() {
		t.Fatal("verified provenance or update history missing", got)
	}
	offline := source
	offline.Remote = nil
	if _, err = Refresh(ctx, offline, nil, now.Add(time.Minute)); err == nil {
		t.Fatal("offline-only source allowed a network update")
	}
	if history := Probe(ctx, offline, now).LastUpdate; history != got.LastUpdate {
		t.Fatal("a source without download endpoints overwrote update history", history)
	}
	fetcher.err = nil
	fetcher.download = fixturePackage(t, source, key, 2, func(p *database.IOCPackage) { p.Source.License = "unapproved" })
	before := fetcher.payloads
	if _, err = Refresh(ctx, source, fetcher, now); err == nil || fetcher.payloads != before {
		t.Fatal("the payload was requested before checking the authenticated license", err, fetcher.payloads)
	}
	fetcher.download = fixturePackage(t, source, key, 2, nil)
	other := fixturePackage(t, source, key, 3, func(p *database.IOCPackage) { p.Source.Version = "alternative-fixture" })
	other.Verified.Expires = fetcher.download.Verified.Expires
	other.Metadata, _ = json.Marshal(other.Verified)
	other.Signature = ed25519.Sign(key, other.Metadata)
	if len(other.Metadata) != len(fetcher.download.Metadata) {
		t.Fatal("alternate header fixture would not fully replace the downloader's buffer")
	}
	fetcher.payloadResult = &other
	if _, err = Refresh(ctx, source, fetcher, now); err == nil {
		t.Fatal("the accepted update header changed between download phases")
	}
	if got = Probe(ctx, source, now); got.Sequence != 1 || got.LastUpdate.Status != "UPDATE_FAILED" {
		t.Fatal("unreviewed header changed the active signed source", got)
	}
	fetcher.payloadResult = nil
	// Even a caller-supplied downloader cannot substitute a payload after metadata verification.
	fetcher.download = fixturePackage(t, source, key, 2, nil)
	fetcher.download.Payload = []byte(`{"forged":true}`)
	if _, err = Refresh(ctx, source, fetcher, now); err == nil {
		t.Fatal("substituted payload accepted")
	}
	if got = Probe(ctx, source, now); got.Sequence != 1 {
		t.Fatal(got)
	}
	blob := filepath.Join(source.Registry.StoreRoot, "blob-"+got.PayloadSHA256+".bin")
	if err = os.WriteFile(blob, []byte("altered after activation"), 0600); err != nil {
		t.Fatal(err)
	}
	if got = Probe(ctx, source, now); got.DataHealth != "INTEGRITY_FAILED" || !got.LastIntegrityVerification.IsZero() || got.BundleObjects != nil || got.PayloadSHA256 != "" {
		t.Fatal("corrupt source reported verified", got)
	}
}

func TestUpdateHistoryMergesOutOfOrderAndConcurrentResults(t *testing.T) {
	ctx := t.Context()
	source, _ := fixtureSource(t)
	first := time.Now().UTC().Add(-time.Hour)
	downloaded := first.Add(time.Minute)
	failed := first.Add(2 * time.Minute)
	installed := first.Add(3 * time.Minute)

	if err := record(ctx, source, UpdateStatus{CheckedAt: failed, Status: "UPDATE_FAILED", Transport: "HTTPS"}); err != nil {
		t.Fatal(err)
	}
	if err := record(ctx, source, UpdateStatus{CheckedAt: downloaded, Status: "UPDATED", Transport: "HTTPS", Sequence: 4}); err != nil {
		t.Fatal(err)
	}
	if history := Probe(ctx, source, time.Now().UTC()).LastUpdate; history.Status != "UPDATE_FAILED" ||
		!history.LastFailedUpdate.Equal(failed) || !history.LastSuccessfulDownload.Equal(downloaded) {
		t.Fatal("older completion erased the later attempt or failed to record its own success", history)
	}

	results := make(chan error, 2)
	for _, status := range []UpdateStatus{
		{CheckedAt: installed, Status: "UPDATED", Transport: "OFFLINE", Sequence: 5},
		{CheckedAt: installed, Status: "CHECKING", Transport: "HTTPS"},
	} {
		go func() { results <- record(ctx, source, status) }()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	history := Probe(ctx, source, time.Now().UTC()).LastUpdate
	if history.Status != "UPDATED" || history.Sequence != 5 || !history.LastSuccessfulInstall.Equal(installed) ||
		!history.LastSuccessfulDownload.Equal(downloaded) || !history.LastFailedUpdate.Equal(failed) {
		t.Fatal("concurrent records overwrote the final outcome or known history", history)
	}
}
