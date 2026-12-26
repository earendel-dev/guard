package intelligence

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/updates"
	"testing"
	"time"
)

func TestRotatedIOCOfflineAndRemoteManagerRetainOriginalTrustAnchor(t *testing.T) {
	ctx := context.Background()
	source, old := fixtureSource(t)
	now := time.Now().UTC()
	first := fixturePackage(t, source, old, 1, nil)
	if _, err := Install(ctx, source, first.Metadata, first.Payload, first.Signature, now); err != nil {
		t.Fatal(err)
	}
	nextPub, next, _ := ed25519.GenerateKey(rand.Reader)
	metadata, _ := json.Marshal(updates.RotationMetadata{Schema: 1, Component: source.Registry.Component, Generation: 1, AfterSequence: 1, PreviousFingerprint: source.Fingerprint, NewPublicKey: base64.StdEncoding.EncodeToString(nextPub), Expires: now.Add(time.Hour)})
	rotation := updates.Rotation{Metadata: metadata, OldSignature: ed25519.Sign(old, metadata), NewSignature: ed25519.Sign(next, metadata)}
	store, err := Open(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.RotateKey(ctx, source.Registry.Component, rotation, updates.KeyFingerprint(nextPub), now); err != nil {
		t.Fatal(err)
	}
	health := Probe(ctx, source, now)
	if health.KeyGeneration != 1 || health.Fingerprint != source.Fingerprint || health.CurrentSigningFingerprint != updates.KeyFingerprint(nextPub) || health.ActiveSignerFingerprint != source.Fingerprint {
		t.Fatal("root/current/active signer conflated", health)
	}
	bad := fixturePackage(t, source, old, 2, nil)
	if _, err = Install(ctx, source, bad.Metadata, bad.Payload, bad.Signature, now); !errors.Is(err, updates.ErrSignature) {
		t.Fatal("retired key accepted by IOC manager", err)
	}
	second := fixturePackage(t, source, next, 2, nil)
	if _, err = Install(ctx, source, second.Metadata, second.Payload, second.Signature, now); err != nil {
		t.Fatal("offline new-key installation failed", err)
	}
	loaded, err := database.LoadIOC(ctx, source.Registry, now)
	if err != nil || loaded.Activation.Sequence != 2 || len(loaded.Activation.KeyProof) != 1 {
		t.Fatal("original-anchor IOC loader rejected rotated package", err)
	}
	third := fixturePackage(t, source, next, 3, nil)
	downloader := &stubDownload{download: third}
	status, err := Refresh(ctx, source, downloader, now)
	if err != nil || status.Status != "UPDATED" || downloader.payloads != 1 {
		t.Fatal("managed download did not use rotated authority", status, err)
	}
	serialized, _ := json.Marshal(loaded.Activation)
	var proof updates.Activation
	json.Unmarshal(serialized, &proof)
	if _, err = database.ValidateIOC(source.Registry, proof, loaded.Raw, now); err != nil {
		t.Fatal("exported source provenance cannot verify from initial root", err)
	}
	proof.KeyProof[0].NewSignature[0] ^= 1
	if _, err = database.ValidateIOC(source.Registry, proof, loaded.Raw, now); err == nil {
		t.Fatal("damaged key proof accepted")
	}
}
