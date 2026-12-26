package updates

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestActiveSourceBlocksActivationAcrossStores(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	root := filepath.Join(t.TempDir(), "source")
	store, err := OpenStore(context.Background(), root, map[string]ed25519.PublicKey{"fixture-rules": pub})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	payload := []byte("old verified data")
	metadata, signature := signedFixture(t, key, 1, payload, now)
	if _, err = store.Install(context.Background(), "fixture-rules", metadata, payload, signature, now); err != nil {
		t.Fatal(err)
	}
	release, err := HoldSource(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	secondRelease, err := HoldSource(context.Background(), root)
	if err != nil {
		t.Fatal("independent readers must coexist", err)
	}
	secondRelease()
	other, err := OpenStore(context.Background(), root, map[string]ed25519.PublicKey{"fixture-rules": pub})
	if err != nil {
		t.Fatal(err)
	}
	next := []byte("new verified data")
	metadata, signature = signedFixture(t, key, 2, next, now)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err = other.Install(ctx, "fixture-rules", metadata, next, signature, now); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("source changed while a session held it", err)
	}
	active, err := other.Latest(context.Background(), "fixture-rules")
	if err != nil || active.Sequence != 1 {
		t.Fatal("deferred update advanced rollback state", active, err)
	}
	release()
	if _, err = other.Install(context.Background(), "fixture-rules", metadata, next, signature, now); err != nil {
		t.Fatal("activation did not resume after session released source", err)
	}
}
