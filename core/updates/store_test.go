package updates

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestInterruptedBlobWriteCanRetryWithoutReplacingOldData(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	root := filepath.Join(t.TempDir(), "updates")
	store, err := OpenStore(ctx, root, map[string]ed25519.PublicKey{"fixture-rules": pub})
	if err != nil {
		t.Fatal(err)
	}
	m1, s1 := signedFixture(t, key, 1, []byte("first"), now)
	if _, err = store.Install(ctx, "fixture-rules", m1, []byte("first"), s1, now); err != nil {
		t.Fatal(err)
	}
	interrupted := errors.New("simulated interruption before blob publication")
	store.beforeBlobPublish = func() error { return interrupted }
	m2, s2 := signedFixture(t, key, 2, []byte("second"), now)
	if _, err = store.Install(ctx, "fixture-rules", m2, []byte("second"), s2, now); !errors.Is(err, interrupted) {
		t.Fatal(err)
	}
	active, raw, err := store.Current(ctx, "fixture-rules", now)
	if err != nil || active.Sequence != 1 || string(raw) != "first" {
		t.Fatal("interruption changed active data", err)
	}
	reopened, err := OpenStore(ctx, root, map[string]ed25519.PublicKey{"fixture-rules": pub})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = reopened.Install(ctx, "fixture-rules", m2, []byte("second"), s2, now); err != nil {
		t.Fatal("interrupted blob blocked retry", err)
	}
	active, raw, err = reopened.Current(ctx, "fixture-rules", now)
	if err != nil || active.Sequence != 2 || string(raw) != "second" {
		t.Fatal(active, err)
	}
}

// TestStoreLockHelper holds only a synthetic fixture lock until its parent kills it.
func TestStoreLockHelper(t *testing.T) {
	root := os.Getenv("GUARD_UPDATE_LOCK_FIXTURE")
	if root == "" {
		return
	}
	s := &Store{root: root}
	release, e := s.lock(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	fmt.Println("LOCKED")
	time.Sleep(time.Minute)
}

// TestStorePinsCanonicalRoot prevents a later ancestor-link retarget from redirecting state.
func TestStorePinsCanonicalRoot(t *testing.T) {
	parent := t.TempDir()
	realParent := filepath.Join(parent, "real")
	otherParent := filepath.Join(parent, "other")
	os.Mkdir(realParent, 0700)
	os.Mkdir(otherParent, 0700)
	alias := filepath.Join(parent, "alias")
	if e := os.Symlink(realParent, alias); e != nil {
		t.Skip("OS does not permit fixture directory links")
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	s, e := OpenStore(context.Background(), filepath.Join(alias, "updates"), map[string]ed25519.PublicKey{"fixture-rules": pub})
	if e != nil {
		t.Fatal(e)
	}
	expected, _ := filepath.EvalSymlinks(filepath.Join(realParent, "updates"))
	if s.root != expected {
		t.Fatal("store did not pin canonical identity")
	}
	os.Remove(alias)
	if e = os.Symlink(otherParent, alias); e != nil {
		t.Fatal(e)
	}
	if _, e = s.readState(); e != nil {
		t.Fatal("ancestor alias redirected existing store", e)
	}
}

// TestStoreCrashReleasesLock proves an OS-terminated process cannot strand a lock file.
func TestStoreCrashReleasesLock(t *testing.T) {
	now := time.Now().UTC()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	root := filepath.Join(t.TempDir(), "updates")
	s, e := OpenStore(context.Background(), root, map[string]ed25519.PublicKey{"fixture-rules": pub})
	if e != nil {
		t.Fatal(e)
	}
	payload := []byte("inert")
	metadata, sig := signedFixture(t, key, 1, payload, now)
	if _, e = s.Install(context.Background(), "fixture-rules", metadata, payload, sig, now); e != nil {
		t.Fatal(e)
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, exe, "-test.run=^TestStoreLockHelper$")
	child.Env = append(os.Environ(), "GUARD_UPDATE_LOCK_FIXTURE="+root)
	stdout, e := child.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = child.Start(); e != nil {
		t.Fatal(e)
	}
	line, e := bufio.NewReader(stdout).ReadString('\n')
	if e != nil || line != "LOCKED\n" {
		child.Process.Kill()
		child.Wait()
		t.Fatal("child did not acquire fixture lock", e, line)
	}
	if e = child.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	child.Wait()
	if _, data, e := s.Current(ctx, "fixture-rules", now); e != nil || string(data) != "inert" {
		t.Fatal("crashed process stranded update store", e)
	}
}

// TestRejectedUpdatePreservesState ensures invalid new packages cannot alter active history.
func TestRejectedUpdatePreservesState(t *testing.T) {
	now := time.Now().UTC()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	root := filepath.Join(t.TempDir(), "updates")
	s, e := OpenStore(context.Background(), root, map[string]ed25519.PublicKey{"fixture-rules": pub})
	if e != nil {
		t.Fatal(e)
	}
	payload := []byte("v1")
	metadata, sig := signedFixture(t, key, 1, payload, now)
	if _, e = s.Install(context.Background(), "fixture-rules", metadata, payload, sig, now); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(filepath.Join(root, "state.json"))
	next := []byte("v2")
	m2, s2 := signedFixture(t, key, 2, next, now)
	invalid := append([]byte(nil), s2...)
	invalid[0] ^= 1
	for _, test := range []struct{ payload, signature []byte }{{next, invalid}, {[]byte("different"), s2}} {
		if _, e = s.Install(context.Background(), "fixture-rules", m2, test.payload, test.signature, now); e == nil {
			t.Fatal("invalid package accepted")
		}
		after, _ := os.ReadFile(filepath.Join(root, "state.json"))
		if !bytes.Equal(before, after) {
			t.Fatal("failed package changed accepted state")
		}
	}
}

// signedFixture creates an inert publisher-authenticated blob with an explicit lifetime.
func signedFixture(t *testing.T, key ed25519.PrivateKey, sequence uint64, payload []byte, now time.Time) ([]byte, []byte) {
	t.Helper()
	hash := sha256.Sum256(payload)
	metadata, e := json.Marshal(Metadata{1, sequence, now.Add(time.Hour), hex.EncodeToString(hash[:]), "CC0-1.0", "fixture-rules"})
	if e != nil {
		t.Fatal(e)
	}
	return metadata, ed25519.Sign(key, metadata)
}

// TestStoreRestartRollbackAndTamper verifies persistent monotonicity and data integrity.
func TestStoreRestartRollbackAndTamper(t *testing.T) {
	now := time.Now().UTC()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	root := filepath.Join(t.TempDir(), "updates")
	keys := map[string]ed25519.PublicKey{"fixture-rules": pub}
	s, e := OpenStore(context.Background(), root, keys)
	if e != nil {
		t.Fatal(e)
	}
	payload := []byte("synthetic rules v2")
	metadata, sig := signedFixture(t, key, 2, payload, now)
	if _, e = s.Install(context.Background(), "fixture-rules", metadata, payload, sig, now); e != nil {
		t.Fatal(e)
	}
	s, e = OpenStore(context.Background(), root, keys)
	if e != nil {
		t.Fatal(e)
	}
	active, data, e := s.Current(context.Background(), "fixture-rules", now)
	if e != nil || string(data) != string(payload) || active.Sequence != 2 {
		t.Fatal(active, string(data), e)
	}
	old, oldSig := signedFixture(t, key, 1, []byte("old"), now)
	if _, e = s.Install(context.Background(), "fixture-rules", old, []byte("old"), oldSig, now); e == nil {
		t.Fatal("restart allowed rollback")
	}
	if _, e = s.Install(context.Background(), "fixture-rules", metadata, []byte("tampered"), sig, now); e == nil {
		t.Fatal("bad payload accepted")
	}
	if _, _, e = s.Current(context.Background(), "fixture-rules", now.Add(2*time.Hour)); e == nil {
		t.Fatal("expired rules returned")
	}
	path := filepath.Join(root, "blob-"+active.SHA256+".bin")
	os.WriteFile(path, []byte("tampered"), 0600)
	if _, _, e = s.Current(context.Background(), "fixture-rules", now); e == nil {
		t.Fatal("modified installed rules returned")
	}
	os.Remove(filepath.Join(root, "state.json"))
	if _, e = OpenStore(context.Background(), root, keys); e == nil {
		t.Fatal("missing ledger silently reset")
	}
}

// TestStoreInterruptedActivation retains the old selection and recovers without deleting evidence.
func TestStoreInterruptedActivation(t *testing.T) {
	now := time.Now().UTC()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	root := filepath.Join(t.TempDir(), "updates")
	keys := map[string]ed25519.PublicKey{"fixture-rules": pub}
	s, e := OpenStore(context.Background(), root, keys)
	if e != nil {
		t.Fatal(e)
	}
	one := []byte("v1")
	m, sig := signedFixture(t, key, 1, one, now)
	if _, e = s.Install(context.Background(), "fixture-rules", m, one, sig, now); e != nil {
		t.Fatal(e)
	}
	two := []byte("v2")
	m2, sig2 := signedFixture(t, key, 2, two, now)
	s.beforeCommit = func() error { return errors.New("injected failure before activation") }
	if _, e = s.Install(context.Background(), "fixture-rules", m2, two, sig2, now); e == nil {
		t.Fatal("injected failure hidden")
	}
	s, e = OpenStore(context.Background(), root, keys)
	if e != nil {
		t.Fatal(e)
	}
	active, data, e := s.Current(context.Background(), "fixture-rules", now)
	if e != nil || active.Sequence != 1 || string(data) != "v1" {
		t.Fatal("interrupted activation lost previous state", e)
	}
	if _, e = s.Install(context.Background(), "fixture-rules", m2, two, sig2, now); e != nil {
		t.Fatal("safe retry failed:", e)
	}
	entries, _ := os.ReadDir(root)
	blobs := 0
	for _, entry := range entries {
		if len(entry.Name()) > 5 && entry.Name()[:5] == "blob-" {
			blobs++
		}
	}
	if blobs != 2 {
		t.Fatal("old blobs removed", blobs)
	}
}

// TestIndependentStoresSerialize proves OS locking spans separate Store instances.
func TestIndependentStoresSerialize(t *testing.T) {
	now := time.Now().UTC()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	root := filepath.Join(t.TempDir(), "updates")
	keys := map[string]ed25519.PublicKey{"fixture-rules": pub}
	first, e := OpenStore(context.Background(), root, keys)
	if e != nil {
		t.Fatal(e)
	}
	second, e := OpenStore(context.Background(), root, keys)
	if e != nil {
		t.Fatal(e)
	}
	data := []byte("same update")
	metadata, sig := signedFixture(t, key, 1, data, now)
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for _, s := range []*Store{first, second} {
		workers.Add(1)
		go func(s *Store) {
			defer workers.Done()
			_, e := s.Install(context.Background(), "fixture-rules", metadata, data, sig, now)
			results <- e
		}(s)
	}
	workers.Wait()
	close(results)
	success := 0
	for e := range results {
		if e == nil {
			success++
		}
	}
	if success != 1 {
		t.Fatal("duplicate sequence race", success)
	}
	release, e := first.lock(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, _, e = second.Current(ctx, "fixture-rules", now); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal("blocked operation ignored cancellation", e)
	}
	release()
}

// TestStoreCorruptLedgerAndUnknownPublisher fails closed without executing any payload.
func TestStoreCorruptLedgerAndUnknownPublisher(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	keys := map[string]ed25519.PublicKey{"fixture-rules": pub}
	root := filepath.Join(t.TempDir(), "updates")
	s, e := OpenStore(context.Background(), root, keys)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Install(context.Background(), "unknown", nil, nil, nil, time.Now()); e == nil {
		t.Fatal("unknown publisher accepted")
	}
	os.WriteFile(filepath.Join(root, "state.json"), []byte(`{"schema":1,"components":{"fixture-rules":{"sequence":999}}}`), 0600)
	if _, e = OpenStore(context.Background(), root, keys); e == nil {
		t.Fatal("forged high-water accepted")
	}
	if _, e = OpenStore(context.Background(), t.TempDir(), map[string]ed25519.PublicKey{"../escape": pub}); e == nil {
		t.Fatal("component traversal accepted")
	}
}
