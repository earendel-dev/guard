//go:build linux

package updates

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/guard"
	"github.com/earendel-dev/guard/core/integrity"
)

func TestReadOnlyReopenDoesNotTripAcceptedSourceWatch(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	root := filepath.Join(t.TempDir(), "source")
	keys := map[string]ed25519.PublicKey{"fixture-rules": pub}
	s, err := OpenStore(ctx, root, keys)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("synthetic accepted rules")
	metadata, signature := signedFixture(t, key, 1, payload, now)
	active, err := s.Install(ctx, "fixture-rules", metadata, payload, signature, now)
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(root, "state.json")
	stateHash, err := integrity.Digest(state)
	if err != nil {
		t.Fatal(err)
	}
	m, err := guard.New(map[string]string{state: stateHash, filepath.Join(root, "blob-"+active.SHA256+".bin"): active.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	if err = m.StartEvents(ctx); err != nil {
		t.Fatal(err)
	}
	defer m.StopEvents()
	for i := 0; i < 4; i++ {
		reopened, e := OpenStore(ctx, root, keys)
		if e != nil {
			t.Fatal(e)
		}
		if _, _, e = reopened.Current(ctx, "fixture-rules", now); e != nil {
			t.Fatal(e)
		}
		if _, _, e = reopened.SigningIdentity(ctx, "fixture-rules"); e != nil {
			t.Fatal(e)
		}
	}
	if err = m.StopEvents(); err != nil {
		t.Fatal("read-only source health caused a mutation event", err, m.Snapshot())
	}
	if err = m.Check(); err != nil {
		t.Fatal("source changed after read-only reopen", err)
	}
}
