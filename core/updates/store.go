// Package updates also maintains an owner-private, crash-recoverable offline blob store.
// It does not extract archives, replace running programs or implement the full TUF roles.
package updates

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/earendel-dev/guard/core/integrity"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var componentID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

// Activation atomically binds the highest accepted sequence to its verified payload.
type Activation struct {
	Sequence  uint64     `json:"sequence"`
	SHA256    string     `json:"sha256"`
	Metadata  []byte     `json:"metadata"`
	Signature []byte     `json:"signature"`
	KeyProof  []Rotation `json:"key_proof,omitempty"`
}

// Receipt preserves the publisher-signed bytes for every accepted local activation.
type Receipt struct {
	Component  string     `json:"component"`
	AcceptedAt time.Time  `json:"accepted_at"`
	Activation Activation `json:"activation"`
}
type storeState struct {
	Schema     int                   `json:"schema"`
	Components map[string]Activation `json:"components"`
	History    []Receipt             `json:"history"`
	Rotations  []Rotation            `json:"rotations,omitempty"`
}

// Store serializes installs across processes and retains all previous immutable blobs.
type Store struct {
	root              string
	keys              map[string]ed25519.PublicKey
	beforeCommit      func() error
	beforeBlobPublish func() error
}

// OpenStore requires explicit component trust keys; a missing state is never silently reset.
func OpenStore(ctx context.Context, root string, keys map[string]ed25519.PublicKey) (*Store, error) {
	if len(keys) == 0 || len(keys) > 1024 {
		return nil, errors.New("explicit bounded component trust registry required")
	}
	copyKeys := map[string]ed25519.PublicKey{}
	for id, key := range keys {
		if !componentID.MatchString(id) || len(key) != ed25519.PublicKeySize {
			return nil, errors.New("invalid component identity or trust key")
		}
		copyKeys[id] = append(ed25519.PublicKey(nil), key...)
	}
	absolute, e := filepath.Abs(root)
	if e != nil {
		return nil, e
	}
	if e = os.MkdirAll(absolute, 0700); e != nil {
		return nil, e
	}
	info, e := os.Lstat(absolute)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("update root must be a real private directory")
	}
	resolved, e := filepath.EvalSymlinks(absolute)
	if e != nil {
		return nil, e
	}
	resolvedInfo, e := os.Lstat(resolved)
	if e != nil || !resolvedInfo.IsDir() || resolvedInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(info, resolvedInfo) {
		return nil, errors.New("update root identity changed during canonicalization")
	}
	// Pin the resolved directory, not a mutable ancestor alias or Windows short filename.
	absolute = resolved
	if e = integrity.RestrictDirectory(absolute); e != nil {
		return nil, e
	}
	s := &Store{root: absolute, keys: copyKeys}
	unlock, e := s.lock(ctx)
	if e != nil {
		return nil, e
	}
	defer unlock()
	_, e = os.Lstat(filepath.Join(absolute, "state.json"))
	if errors.Is(e, os.ErrNotExist) {
		files, err := os.ReadDir(absolute)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			if f.Name() != ".lock" {
				return nil, errors.New("update state missing in nonempty store; refusing rollback reset")
			}
		}
		if e = s.commit(storeState{Schema: 1, Components: map[string]Activation{}, History: []Receipt{}}); e != nil {
			return nil, e
		}
	} else if e != nil {
		return nil, e
	}
	if _, e = s.readState(); e != nil {
		return nil, e
	}
	return s, nil
}

// readRegular enforces size/type limits even if a file grows during reading.
func readRegular(path string, limit int64) ([]byte, error) {
	return integrity.ReadFileBounded(path, limit)
}

// readState checks every active publisher signature before trusting local sequence numbers.
func (s *Store) readState() (storeState, error) {
	var state storeState
	data, e := readRegular(filepath.Join(s.root, "state.json"), 8<<20)
	if e != nil {
		return state, e
	}
	if e = json.Unmarshal(data, &state); e != nil {
		return state, e
	}
	if state.Schema != 1 || state.Components == nil || len(state.Components) > 1024 || state.History == nil || len(state.History) > 10000 {
		return state, errors.New("invalid update state")
	}
	proofs, e := s.proofs(state)
	if e != nil {
		return state, e
	}
	schedules := map[string][]keyEpoch{}
	for id, key := range s.keys {
		schedules[id], e = keySchedule(key, id, proofs[id])
		if e != nil {
			return state, e
		}
	}
	for id, active := range state.Components {
		if e = s.verifyActivation(id, active, keyAt(schedules[id], active.Sequence)); e != nil {
			return state, e
		}
	}
	last := map[string]Activation{}
	var previousTime time.Time
	for _, receipt := range state.History {
		if e = s.verifyActivation(receipt.Component, receipt.Activation, keyAt(schedules[receipt.Component], receipt.Activation.Sequence)); e != nil {
			return state, e
		}
		if receipt.AcceptedAt.IsZero() || receipt.AcceptedAt.Before(previousTime) || receipt.Activation.Sequence <= last[receipt.Component].Sequence {
			return state, errors.New("update receipt history is inconsistent")
		}
		previousTime = receipt.AcceptedAt
		last[receipt.Component] = receipt.Activation
	}
	if len(last) != len(state.Components) {
		return state, errors.New("update activation missing accepted receipt")
	}
	for id, active := range state.Components {
		receipt := last[id]
		if active.Sequence != receipt.Sequence || active.SHA256 != receipt.SHA256 || !bytes.Equal(active.Metadata, receipt.Metadata) || !bytes.Equal(active.Signature, receipt.Signature) {
			return state, errors.New("update activation does not match latest receipt")
		}
	}
	return state, nil
}

// verifyActivation authenticates a historical binding without requiring it to be unexpired.
func (s *Store) verifyActivation(id string, active Activation, key ed25519.PublicKey) error {
	if len(key) != ed25519.PublicKeySize || len(active.Metadata) > 64<<10 || !ed25519.Verify(key, active.Metadata, active.Signature) {
		return ErrSignature
	}
	var metadata Metadata
	metadata, e := VerifyMetadata(active.Metadata, active.Signature, key, id, 0, time.Time{})
	if e != nil {
		return e
	}
	if metadata.Schema != 1 || metadata.Component != id || metadata.Sequence != active.Sequence || metadata.Sequence == 0 || metadata.SHA256 != active.SHA256 || len(metadata.SHA256) != 64 || metadata.License == "" {
		return errors.New("stored update sequence or content binding invalid")
	}
	if _, e := hex.DecodeString(active.SHA256); e != nil {
		return errors.New("invalid stored content hash")
	}
	return nil
}

// writeExclusive preserves existing blobs and synchronizes complete bytes before activation.
func writeExclusive(path string, data []byte, beforePublish func() error) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".blob-pending-")
	if e != nil {
		return e
	}
	if _, e = f.Write(data); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if beforePublish != nil {
		if e = beforePublish(); e != nil {
			return e
		}
	}
	return publishBlob(f.Name(), path, filepath.Dir(path))
}

// commit replaces sequence and active pointer in one same-directory state transaction.
// Failed pre-commit writes leave inactive data intact for inspection or a safe retry.
func (s *Store) commit(state storeState) error {
	data, e := json.Marshal(state)
	if e != nil {
		return e
	}
	if len(data) > 8<<20 {
		return errors.New("update state limit exceeded")
	}
	temporary, e := os.CreateTemp(s.root, ".state-pending-")
	if e != nil {
		return e
	}
	path := temporary.Name()
	if _, e = temporary.Write(data); e == nil {
		e = temporary.Sync()
	}
	closeError := temporary.Close()
	if e != nil {
		return e
	}
	if closeError != nil {
		return closeError
	}
	if s.beforeCommit != nil {
		if e = s.beforeCommit(); e != nil {
			return e
		}
	}
	return replaceState(path, filepath.Join(s.root, "state.json"), s.root)
}

// Install verifies before writing and durably advances the active/highest sequence together.
// It stores opaque data only; activation is not permission to execute a module or install a binary.
func (s *Store) Install(ctx context.Context, component string, metadata, payload, signature []byte, now time.Time) (Activation, error) {
	var active Activation
	key, ok := s.keys[component]
	if !ok {
		return active, errors.New("component publisher not enrolled")
	}
	releaseUsage, e := lockUsage(ctx, s.root, true)
	if e != nil {
		return active, e
	}
	defer releaseUsage()
	unlock, e := s.lock(ctx)
	if e != nil {
		return active, e
	}
	defer unlock()
	if e = ctx.Err(); e != nil {
		return active, e
	}
	state, e := s.readState()
	if e != nil {
		return active, e
	}
	proofs, e := s.proofs(state)
	if e != nil {
		return active, e
	}
	key, e = KeyForProof(key, component, 0, proofs[component])
	if e != nil {
		return active, e
	}
	verified, e := Verify(metadata, payload, signature, key, component, state.Components[component].Sequence, now)
	if e != nil {
		return active, e
	}
	blob := filepath.Join(s.root, "blob-"+verified.SHA256+".bin")
	if e = writeExclusive(blob, payload, s.beforeBlobPublish); errors.Is(e, os.ErrExist) {
		actual, err := integrity.Digest(blob)
		if err != nil || actual != verified.SHA256 {
			return active, errors.New("existing immutable blob is corrupted")
		}
	} else if e != nil {
		return active, e
	}
	active = Activation{Sequence: verified.Sequence, SHA256: verified.SHA256, Metadata: append([]byte(nil), metadata...), Signature: append([]byte(nil), signature...)}
	state.Components[component] = active
	acceptedAt := time.Now().UTC()
	if len(state.History) > 0 && acceptedAt.Before(state.History[len(state.History)-1].AcceptedAt) {
		return Activation{}, errors.New("update clock moved backwards")
	}
	state.History = append(state.History, Receipt{component, acceptedAt, active})
	if len(state.History) > 10000 {
		return Activation{}, errors.New("accepted-update receipt limit reached; no automatic history deletion")
	}
	if e = ctx.Err(); e != nil {
		return Activation{}, e
	}
	if e = s.commit(state); e != nil {
		return Activation{}, e
	}
	active.KeyProof = proofs[component]
	return active, nil
}

// Current returns only signature/hash-verified unexpired data selected by persistent state.
func (s *Store) Current(ctx context.Context, component string, now time.Time) (Activation, []byte, error) {
	var empty Activation
	key, ok := s.keys[component]
	if !ok {
		return empty, nil, errors.New("unknown component")
	}
	unlock, e := s.lock(ctx)
	if e != nil {
		return empty, nil, e
	}
	defer unlock()
	state, e := s.readState()
	if e != nil {
		return empty, nil, e
	}
	active, ok := state.Components[component]
	if !ok {
		return empty, nil, os.ErrNotExist
	}
	proofs, e := s.proofs(state)
	if e != nil {
		return empty, nil, e
	}
	key, e = KeyForProof(key, component, active.Sequence, proofs[component])
	if e != nil {
		return empty, nil, e
	}
	active.KeyProof = proofs[component]
	payload, e := readRegular(filepath.Join(s.root, "blob-"+active.SHA256+".bin"), 32<<20)
	if e != nil {
		return empty, nil, e
	}
	if _, e = Verify(active.Metadata, payload, active.Signature, key, component, 0, now); e != nil {
		return empty, nil, e
	}
	return active, payload, nil
}

// lock keeps independent Core instances from racing the persistent rollback ledger.
func (s *Store) lock(ctx context.Context) (func(), error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	path := filepath.Join(s.root, ".lock")
	if info, e := os.Lstat(path); e == nil && !info.Mode().IsRegular() {
		return nil, errors.New("unsafe update lock")
	}
	file, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		acquired, e := tryLock(file)
		if e != nil {
			file.Close()
			return nil, e
		}
		if acquired {
			return func() { file.Close() }, nil
		}
		select {
		case <-ctx.Done():
			file.Close()
			return nil, ctx.Err()
		case <-deadline.C:
			file.Close()
			return nil, fmt.Errorf("update store is busy")
		case <-ticker.C:
		}
	}
}
