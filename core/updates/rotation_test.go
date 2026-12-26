package updates

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func rotationFixture(t *testing.T, old, next ed25519.PrivateKey, generation, after uint64, now time.Time) Rotation {
	t.Helper()
	m := RotationMetadata{Schema: 1, Component: "fixture-rules", Generation: generation, AfterSequence: after, PreviousFingerprint: KeyFingerprint(old.Public().(ed25519.PublicKey)), NewPublicKey: base64.StdEncoding.EncodeToString(next.Public().(ed25519.PublicKey)), Expires: now.Add(time.Hour)}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return Rotation{Metadata: raw, OldSignature: ed25519.Sign(old, raw), NewSignature: ed25519.Sign(next, raw)}
}

func rotationStore(t *testing.T) (*Store, ed25519.PrivateKey, ed25519.PrivateKey, time.Time) {
	t.Helper()
	oldPub, old, _ := ed25519.GenerateKey(rand.Reader)
	_, next, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	store, err := OpenStore(context.Background(), filepath.Join(t.TempDir(), "store"), map[string]ed25519.PublicKey{"fixture-rules": oldPub})
	if err != nil {
		t.Fatal(err)
	}
	raw, sig := signedFixture(t, old, 1, []byte("original"), now)
	if _, err = store.Install(context.Background(), "fixture-rules", raw, []byte("original"), sig, now); err != nil {
		t.Fatal(err)
	}
	return store, old, next, now
}

func TestDualSignedRotationRetainsHistoryAndRejectsRetiredSignerAfterRestart(t *testing.T) {
	s, old, next, now := rotationStore(t)
	ctx := context.Background()
	rotation := rotationFixture(t, old, next, 1, 1, now)
	if err := s.RotateKey(ctx, "fixture-rules", rotation, KeyFingerprint(next.Public().(ed25519.PublicKey)), now); err != nil {
		t.Fatal(err)
	}
	active, payload, err := s.Current(ctx, "fixture-rules", now)
	if err != nil || active.Sequence != 1 || string(payload) != "original" || len(active.KeyProof) != 1 {
		t.Fatal("rotation discarded current data", err)
	}
	raw, sig := signedFixture(t, old, 2, []byte("retired-key"), now)
	if _, err = s.Install(ctx, "fixture-rules", raw, []byte("retired-key"), sig, now); !errors.Is(err, ErrSignature) {
		t.Fatal("retired key published after cutover", err)
	}
	raw, sig = signedFixture(t, next, 2, []byte("new-key"), now)
	if _, err = s.Install(ctx, "fixture-rules", raw, []byte("new-key"), sig, now); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenStore(ctx, s.root, map[string]ed25519.PublicKey{"fixture-rules": old.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal("history stopped verifying after rotation", err)
	}
	active, payload, err = reopened.Current(ctx, "fixture-rules", now)
	if err != nil || active.Sequence != 2 || string(payload) != "new-key" || len(active.KeyProof) != 1 {
		t.Fatal(active, err)
	}
	verifiedKey, err := KeyForProof(old.Public().(ed25519.PublicKey), "fixture-rules", 2, active.KeyProof)
	if err != nil || !ed25519.Verify(verifiedKey, active.Metadata, active.Signature) {
		t.Fatal("exported activation cannot verify from original root", err)
	}
	key, proof, err := reopened.SigningIdentity(ctx, "fixture-rules")
	if err != nil || KeyFingerprint(key) != KeyFingerprint(next.Public().(ed25519.PublicKey)) || len(proof) != 1 {
		t.Fatal(err)
	}
	proof[0].Metadata[0] = '!'
	if _, _, err = reopened.SigningIdentity(ctx, "fixture-rules"); err != nil {
		t.Fatal("caller mutated persistent authority", err)
	}
	if err = reopened.RotateKey(ctx, "fixture-rules", rotation, KeyFingerprint(next.Public().(ed25519.PublicKey)), now); err == nil {
		t.Fatal("rotation replay accepted")
	}
	if _, err = OpenStore(ctx, s.root, map[string]ed25519.PublicKey{"fixture-rules": next.Public().(ed25519.PublicKey)}); err == nil {
		t.Fatal("initial trust anchor silently replaced")
	}
}

func TestRotationInvalidProposalsNeverChangeActiveState(t *testing.T) {
	for _, mode := range []string{"old_signature", "new_signature", "fingerprint", "generation", "cutover", "expired", "duplicate_field", "same_key", "reuse_key"} {
		t.Run(mode, func(t *testing.T) {
			s, old, next, now := rotationStore(t)
			rotation := rotationFixture(t, old, next, 1, 1, now)
			fp := KeyFingerprint(next.Public().(ed25519.PublicKey))
			var m RotationMetadata
			json.Unmarshal(rotation.Metadata, &m)
			switch mode {
			case "old_signature":
				rotation.OldSignature[0] ^= 1
			case "new_signature":
				rotation.NewSignature[0] ^= 1
			case "fingerprint":
				fp = "wrong"
			case "generation":
				m.Generation = 3
			case "cutover":
				m.AfterSequence = 2
			case "expired":
				m.Expires = now
			case "same_key":
				m.NewPublicKey = base64.StdEncoding.EncodeToString(old.Public().(ed25519.PublicKey))
			case "reuse_key":
				if err := s.RotateKey(context.Background(), "fixture-rules", rotation, fp, now); err != nil {
					t.Fatal(err)
				}
				raw, sig := signedFixture(t, next, 2, []byte("middle"), now)
				if _, err := s.Install(context.Background(), "fixture-rules", raw, []byte("middle"), sig, now); err != nil {
					t.Fatal(err)
				}
				rotation = rotationFixture(t, next, old, 2, 2, now)
				fp = KeyFingerprint(old.Public().(ed25519.PublicKey))
			}
			if mode == "generation" || mode == "cutover" || mode == "expired" || mode == "same_key" {
				rotation.Metadata, _ = json.Marshal(m)
				rotation.OldSignature = ed25519.Sign(old, rotation.Metadata)
				rotation.NewSignature = ed25519.Sign(next, rotation.Metadata)
			}
			if mode == "duplicate_field" {
				rotation.Metadata = append([]byte(`{"schema":1,`), rotation.Metadata[1:]...)
				rotation.OldSignature = ed25519.Sign(old, rotation.Metadata)
				rotation.NewSignature = ed25519.Sign(next, rotation.Metadata)
			}
			before, _ := os.ReadFile(filepath.Join(s.root, "state.json"))
			if err := s.RotateKey(context.Background(), "fixture-rules", rotation, fp, now); err == nil {
				t.Fatal("invalid rotation accepted")
			}
			after, _ := os.ReadFile(filepath.Join(s.root, "state.json"))
			if string(before) != string(after) {
				t.Fatal("invalid proposal changed ledger")
			}
		})
	}
}

func TestRotationLeaseInterruptionAndConcurrentOwners(t *testing.T) {
	s, old, next, now := rotationStore(t)
	rotation := rotationFixture(t, old, next, 1, 1, now)
	fp := KeyFingerprint(next.Public().(ed25519.PublicKey))
	ctx := context.Background()
	release, err := HoldSource(ctx, s.root)
	if err != nil {
		t.Fatal(err)
	}
	timed, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if err = s.RotateKey(timed, "fixture-rules", rotation, fp, now); err == nil {
		t.Fatal("rotated source in active use")
	}
	release()
	before, _ := os.ReadFile(filepath.Join(s.root, "state.json"))
	s.beforeCommit = func() error { return errors.New("synthetic interrupted rotation") }
	if err = s.RotateKey(ctx, "fixture-rules", rotation, fp, now); err == nil {
		t.Fatal("interruption accepted")
	}
	after, _ := os.ReadFile(filepath.Join(s.root, "state.json"))
	if string(before) != string(after) {
		t.Fatal("interruption changed authority")
	}
	s.beforeCommit = nil
	var group sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		group.Go(func() {
			other, e := OpenStore(ctx, s.root, map[string]ed25519.PublicKey{"fixture-rules": old.Public().(ed25519.PublicKey)})
			if e == nil {
				e = other.RotateKey(ctx, "fixture-rules", rotation, fp, now)
			}
			results <- e
		})
	}
	group.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatal("rotation admitted multiple concurrent owners", successes)
	}
}

func TestRotationEnvelopeAndHistoricalKeyEpochs(t *testing.T) {
	s, old, next, now := rotationStore(t)
	ctx := context.Background()
	rotation := rotationFixture(t, old, next, 1, 1, now)
	raw, _ := json.Marshal(rotation)
	if _, err := ParseRotation(raw); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{append(raw, []byte(" trailing")...), []byte(`{"metadata":null,"metadata":null,"old_signature":null,"new_signature":null}`), []byte(`{"metadata":null,"old_signature":null,"new_signature":null,"script":"run"}`)} {
		if _, err := ParseRotation(bad); err == nil {
			t.Fatal("ambiguous rotation envelope accepted")
		}
	}
	if err := s.RotateKey(ctx, "fixture-rules", rotation, KeyFingerprint(next.Public().(ed25519.PublicKey)), now); err != nil {
		t.Fatal(err)
	}
	_, third, _ := ed25519.GenerateKey(rand.Reader)
	tooEarly := rotationFixture(t, next, third, 2, 1, now)
	if err := s.RotateKey(ctx, "fixture-rules", tooEarly, KeyFingerprint(third.Public().(ed25519.PublicKey)), now); err == nil {
		t.Fatal("two rotations at the same data cutover accepted")
	}
	m, sig := signedFixture(t, next, 2, []byte("middle"), now)
	if _, err := s.Install(ctx, "fixture-rules", m, []byte("middle"), sig, now); err != nil {
		t.Fatal(err)
	}
	rotation2 := rotationFixture(t, next, third, 2, 2, now)
	if err := s.RotateKey(ctx, "fixture-rules", rotation2, KeyFingerprint(third.Public().(ed25519.PublicKey)), now); err != nil {
		t.Fatal(err)
	}
	active, _, err := s.Current(ctx, "fixture-rules", now)
	if err != nil {
		t.Fatal(err)
	}
	historical, err := KeyForProof(old.Public().(ed25519.PublicKey), "fixture-rules", 2, active.KeyProof)
	if err != nil || KeyFingerprint(historical) != KeyFingerprint(next.Public().(ed25519.PublicKey)) {
		t.Fatal("historical signature assigned to current writer", err)
	}
	current, proof, err := s.SigningIdentity(ctx, "fixture-rules")
	if err != nil || len(proof) != 2 || KeyFingerprint(current) != KeyFingerprint(third.Public().(ed25519.PublicKey)) {
		t.Fatal(err)
	}
	proof[0], proof[1] = proof[1], proof[0]
	if _, err = KeyForProof(old.Public().(ed25519.PublicKey), "fixture-rules", 0, proof); err == nil {
		t.Fatal("reordered lineage accepted")
	}
}
