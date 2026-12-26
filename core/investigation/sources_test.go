package investigation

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
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/intelligence"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/updates"
)

func sourceService(t *testing.T) (*Service, intelligence.Descriptor, string, ed25519.PrivateKey) {
	t.Helper()
	root := t.TempDir()
	posture, err := filepath.Abs("../../modules/android_posture/analyze.py")
	if err != nil {
		t.Fatal(err)
	}
	c := Config{EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"), PostureScript: posture, ConfigPath: filepath.Join(root, "config.json")}
	raw, _ := json.Marshal(c)
	var owner map[string]any
	json.Unmarshal(raw, &owner)
	owner["future_owner_setting"] = "retain this"
	raw, _ = json.Marshal(owner)
	c.ConfigSHA256, err = configuration.Save(context.Background(), c.ConfigPath, raw, "")
	if err != nil {
		t.Fatal(err)
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	d := intelligence.Descriptor{Schema: 1, Kind: "stix2-ioc", Component: "fixture-iocs", Publisher: "Fixture publisher", PublicKey: base64.StdEncoding.EncodeToString(pub), Licenses: []string{"CC0-1.0"}, AgingHours: 12, StaleHours: 24, ExpiryHours: 48}
	path := filepath.Join(root, "descriptor.json")
	writeDescriptor(t, path, d)
	return New(c), d, path, key
}
func writeDescriptor(t *testing.T, path string, d intelligence.Descriptor) {
	t.Helper()
	raw, _ := json.Marshal(d)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

type scheduledIOCDownload struct {
	head       updates.Download
	payload    []byte
	components []string
	transfers  int
	duringBody func() error
}

func (f *scheduledIOCDownload) FetchMetadata(_ context.Context, source updates.RemoteSource, _ uint64, _ time.Time) (updates.Download, error) {
	f.components = append(f.components, source.Component)
	return f.head, nil
}

func (f *scheduledIOCDownload) FetchPayload(_ context.Context, _ updates.RemoteSource, head updates.Download, _ uint64, _ time.Time) (updates.Download, error) {
	f.transfers++
	head.Payload = f.payload
	if f.duringBody != nil {
		return head, f.duringBody()
	}
	return head, nil
}

func TestScheduledIOCRefreshUsesOnlySelectedReviewedSource(t *testing.T) {
	ctx := t.Context()
	s, descriptor, path, key := sourceService(t)
	fetcher := &scheduledIOCDownload{}
	if result, err := s.refreshActiveIOC(ctx, fetcher); err != nil || result.Status != "NOT_ENROLLED" {
		t.Fatalf("empty profile: %+v, %v", result, err)
	}
	enroll := func(d intelligence.Descriptor) {
		t.Helper()
		writeDescriptor(t, path, d)
		review, err := s.ReviewSource(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ConfirmSource(ctx, review.Nonce, review.Proposal.Fingerprint); err != nil {
			t.Fatal(err)
		}
	}
	enroll(descriptor)
	other := descriptor
	other.Component = "other-fixture"
	other.Remote = &intelligence.Endpoints{Metadata: "https://example.org/meta", Signature: "https://example.org/signature", Payload: "https://example.org/data"}
	enroll(other)
	if result, err := s.refreshActiveIOC(ctx, fetcher); err != nil || result.Status != "NO_APPROVED_REMOTE" ||
		result.Component != descriptor.Component || len(fetcher.components) != 0 {
		t.Fatalf("offline selection used another source: %+v, %v, %v", result, err, fetcher.components)
	}
	descriptor.Remote = &intelligence.Endpoints{Metadata: "https://example.com/meta", Signature: "https://example.com/signature", Payload: "https://example.com/data"}
	enroll(descriptor)
	now := time.Now().UTC()
	bundle := json.RawMessage(`{"type":"bundle","objects":[]}`)
	bundleHash := sha256.Sum256(bundle)
	pack := database.IOCPackage{Schema: 1, Source: database.Source{
		ID: descriptor.Component, Publisher: descriptor.Publisher, Version: "fixture-2", License: "CC0-1.0",
		Updated: now.Add(-time.Hour), SHA256: hex.EncodeToString(bundleHash[:]),
	}, Bundle: bundle}
	fetcher.payload, _ = json.Marshal(pack)
	payloadHash := sha256.Sum256(fetcher.payload)
	fetcher.head.Metadata, _ = json.Marshal(updates.Metadata{Schema: 1, Component: descriptor.Component,
		Sequence: 2, License: "CC0-1.0", Expires: now.Add(24 * time.Hour), SHA256: hex.EncodeToString(payloadHash[:])})
	fetcher.head.Signature = ed25519.Sign(key, fetcher.head.Metadata)
	for _, want := range []string{"UPDATED", "UP_TO_DATE"} {
		result, err := s.refreshActiveIOC(ctx, fetcher)
		if err != nil || result.Status != want || result.Sequence != 2 || result.Component != descriptor.Component {
			t.Fatalf("scheduled refresh: want %s, got %+v: %v", want, result, err)
		}
	}
	if len(fetcher.components) != 2 || fetcher.components[0] != descriptor.Component ||
		fetcher.components[1] != descriptor.Component || fetcher.transfers != 1 {
		t.Fatalf("unexpected source contacts or payload transfers: %+v", fetcher)
	}
	changed := s.config
	entry := *changed.IOC
	entry.Database.Publisher = "Unreviewed publisher"
	changed.IOC = &entry
	if _, err := New(changed).refreshActiveIOC(ctx, fetcher); err == nil || len(fetcher.components) != 2 {
		t.Fatalf("unmatched selected registry reached the network: %v", err)
	}
	fetcher.head.Metadata, _ = json.Marshal(updates.Metadata{Schema: 1, Component: descriptor.Component,
		Sequence: 3, License: "CC0-1.0", Expires: now.Add(24 * time.Hour), SHA256: hex.EncodeToString(payloadHash[:])})
	fetcher.head.Signature = ed25519.Sign(key, fetcher.head.Metadata)
	fetcher.duringBody = func() error { return os.WriteFile(s.config.ConfigPath+latchSuffix, nil, 0600) }
	if _, err := s.refreshActiveIOC(ctx, fetcher); err == nil || fetcher.transfers != 2 {
		t.Fatalf("latch during transfer did not block activation: %v", err)
	}
	health := s.SourceHealth(ctx)
	if len(health) != 2 || !health[0].Active || health[0].Sequence != 2 {
		t.Fatalf("blocked update changed the selected source: %+v", health)
	}
	if _, err := s.refreshActiveIOC(ctx, fetcher); err == nil || len(fetcher.components) != 3 {
		t.Fatalf("latched profile reached the network: %v", err)
	}
}

func TestSourceEnrollmentPreservesSettingsAndPersistentSequence(t *testing.T) {
	ctx := context.Background()
	s, d, path, key := sourceService(t)
	review, err := s.ReviewSource(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.config.Sources) != 0 {
		t.Fatal("review silently trusted source")
	}
	if err = s.ConfirmSource(ctx, review.Nonce, "wrong"); err == nil {
		t.Fatal("fingerprint mismatch accepted")
	}
	review, err = s.ReviewSource(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ConfirmSource(ctx, review.Nonce, review.Proposal.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfirmSource(ctx, review.Nonce, review.Proposal.Fingerprint); err == nil {
		t.Fatal("consumed source approval replayed")
	}
	source := s.config.Sources[0]
	if source.Registry.StoreRoot != filepath.Join(s.config.DataRoot, "source-fixture-iocs") || s.config.IOC.Database.Component != d.Component {
		t.Fatal("owner storage or active selection incorrect")
	}
	data, err := os.ReadFile(s.config.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	json.Unmarshal(data, &saved)
	if saved["future_owner_setting"] != "retain this" {
		t.Fatal("unrelated owner settings lost")
	}
	now := time.Now().UTC()
	bundle := json.RawMessage(`{"type":"bundle","objects":[]}`)
	sum := sha256.Sum256(bundle)
	pack := database.IOCPackage{Schema: 1, Source: database.Source{ID: d.Component, Publisher: d.Publisher, Version: "fixture-1", License: "CC0-1.0", Updated: now.Add(-time.Minute), SHA256: hex.EncodeToString(sum[:])}, Bundle: bundle}
	payload, _ := json.Marshal(pack)
	sum = sha256.Sum256(payload)
	meta, _ := json.Marshal(updates.Metadata{Schema: 1, Component: d.Component, Sequence: 7, License: "CC0-1.0", Expires: now.Add(24 * time.Hour), SHA256: hex.EncodeToString(sum[:])})
	if _, err = intelligence.Install(ctx, source, meta, payload, ed25519.Sign(key, meta), now); err != nil {
		t.Fatal(err)
	}
	legacySource := saved["sources"].([]any)[0].(map[string]any)
	legacySource["auto_update"] = true
	legacySource["interval_hours"] = 24
	legacySource["remote"] = map[string]string{
		"metadata": "https://example.com/meta", "signature": "https://example.com/signature", "payload": "https://example.com/payload",
	}
	legacyConfig, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	var loadedOwnerConfig Config
	if err = json.Unmarshal(legacyConfig, &loadedOwnerConfig); err != nil {
		t.Fatal("legacy owner configuration rejected", err)
	}
	if got := New(loadedOwnerConfig).SourceHealth(ctx); len(got) != 1 || got[0].Sequence != 7 || !got[0].Active || !got[0].RemoteAvailable {
		t.Fatal("legacy schedule settings affected active source, endpoints or antirollback state", got)
	}
	// Editing the descriptor after review cannot alter the approved in-memory proposal.
	d.Publisher = "changed outside review"
	writeDescriptor(t, path, d)
	d.Publisher = source.Registry.Publisher
	writeDescriptor(t, path, d)
	review, err = s.ReviewSource(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ConfirmSource(ctx, review.Nonce, review.Proposal.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if got := s.SourceHealth(ctx); len(got) != 1 || got[0].Sequence != 7 || !got[0].Active {
		t.Fatal("re-enrollment reset antirollback state", got)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	d.PublicKey = base64.StdEncoding.EncodeToString(pub)
	writeDescriptor(t, path, d)
	review, err = s.ReviewSource(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ConfirmSource(ctx, review.Nonce, review.Proposal.Fingerprint); err == nil {
		t.Fatal("unverified key rotation accepted")
	}
	if got := s.SourceHealth(ctx); got[0].Sequence != 7 {
		t.Fatal(got)
	}
}

func TestSourceTasksShareSessionOwnershipAndCancellation(t *testing.T) {
	ctx := context.Background()
	s, _, path, _ := sourceService(t)
	s.running = true
	if _, err := s.ReviewSource(ctx, path); err == nil {
		t.Fatal("source changed during active case")
	}
	s.running = false
	s.latest = &model.Report{CaseID: "retained-case"}
	s.casePath = "retained-path"
	task, done, err := s.sourceTask(ctx, "SOURCE_UPDATE", true)
	if err != nil {
		t.Fatal(err)
	}
	if s.State()["running"] != true {
		t.Fatal("update not visible as busy")
	}
	if _, err = s.Run(ctx, "fixture", true, false); err == nil {
		t.Fatal("case started during source update")
	}
	if _, err = s.ReplayCase(ctx, "fixture", "key"); err == nil {
		t.Fatal("replay started during source update")
	}
	s.Cancel()
	if !errors.Is(task.Err(), context.Canceled) {
		t.Fatal("cancel did not reach source operation")
	}
	done()
	if s.State()["running"] != false || s.latest.CaseID != "retained-case" || s.casePath != "retained-path" {
		t.Fatal("source operation discarded case")
	}
	review, err := s.ReviewSource(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	s.proposal.Expires = time.Now().Add(-time.Second)
	if err = s.ConfirmSource(ctx, review.Nonce, review.Proposal.Fingerprint); err == nil {
		t.Fatal("expired approval accepted")
	}
}

func TestSourceSaveRejectsExternalConfigurationChange(t *testing.T) {
	ctx := context.Background()
	s, _, path, _ := sourceService(t)
	review, err := s.ReviewSource(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(s.config.ConfigPath, []byte(`{"new_owner_decision":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfirmSource(ctx, review.Nonce, review.Proposal.Fingerprint); !errors.Is(err, configuration.ErrConflict) {
		t.Fatal("stale approval overwrote newer settings", err)
	}
	if len(s.config.Sources) != 0 {
		t.Fatal("failed save changed active configuration")
	}
}

func TestSignedOfflineInbox(t *testing.T) {
	ctx := t.Context()
	s, d, path, key := sourceService(t)
	review, err := s.ReviewSource(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ConfirmSource(ctx, review.Nonce, review.Proposal.Fingerprint); err != nil {
		t.Fatal(err)
	}
	inbox := filepath.Join(s.config.IOC.Database.StoreRoot, "incoming")
	if err = os.MkdirAll(inbox, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(inbox, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	bundle := json.RawMessage(`{"type":"bundle","objects":[]}`)
	hash := sha256.Sum256(bundle)
	payload, _ := json.Marshal(database.IOCPackage{Schema: 1, Source: database.Source{ID: d.Component, Publisher: d.Publisher, Version: "v1", License: "CC0-1.0", Updated: now.Add(-time.Hour), SHA256: hex.EncodeToString(hash[:])}, Bundle: bundle})
	hash = sha256.Sum256(payload)
	sign := func(seq uint64) {
		meta, _ := json.Marshal(updates.Metadata{Schema: 1, Component: d.Component, Sequence: seq, License: "CC0-1.0", Expires: now.Add(time.Hour), SHA256: hex.EncodeToString(hash[:])})
		write("metadata.json", meta)
		write("metadata.sig", []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, meta))))
	}
	sign(2)
	if _, err = s.RefreshActiveIOC(ctx); err == nil {
		t.Fatal("incomplete inbox")
	}
	write("package.json", payload)
	for _, want := range []string{"UPDATED", "UP_TO_DATE"} {
		r, e := s.RefreshActiveIOC(ctx)
		if e != nil || r.Status != want {
			t.Fatal(r, e)
		}
	}
	sign(1)
	if _, err = s.RefreshActiveIOC(ctx); err == nil {
		t.Fatal("rollback")
	}
	sign(3)
	write("package.json", []byte("{}"))
	if _, err = s.RefreshActiveIOC(ctx); err == nil {
		t.Fatal("payload substitution")
	}
	sign(2)
	if r, e := s.RefreshActiveIOC(ctx); e != nil || r.Sequence != 2 || r.Status != "UP_TO_DATE" {
		t.Fatal("old data lost", r, e)
	}
}
