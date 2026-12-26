package updates

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"
)

type RotationMetadata struct {
	Schema              int       `json:"schema"`
	Component           string    `json:"component"`
	Generation          uint64    `json:"generation"`
	AfterSequence       uint64    `json:"after_sequence"`
	PreviousFingerprint string    `json:"previous_fingerprint"`
	NewPublicKey        string    `json:"new_public_key"`
	Expires             time.Time `json:"expires"`
}

// Rotation is signed over exact Metadata bytes by both independent keys.
type Rotation struct {
	Metadata     []byte `json:"metadata"`
	OldSignature []byte `json:"old_signature"`
	NewSignature []byte `json:"new_signature"`
}

func ParseRotation(raw []byte) (Rotation, error) {
	var result Rotation
	if len(raw) == 0 || len(raw) > 16<<10 {
		return result, errors.New("rotation envelope size rejected")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return result, errors.New("rotation envelope object required")
	}
	allowed := map[string]bool{"metadata": true, "old_signature": true, "new_signature": true}
	seen := map[string]bool{}
	for d.More() {
		token, e := d.Token()
		if e != nil {
			return result, e
		}
		name, ok := token.(string)
		if !ok || !allowed[name] || seen[name] {
			return result, errors.New("ambiguous rotation envelope rejected")
		}
		seen[name] = true
		var value json.RawMessage
		if e = d.Decode(&value); e != nil {
			return result, e
		}
	}
	if _, err = d.Token(); err != nil {
		return result, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return result, errors.New("trailing rotation envelope")
	}
	if len(seen) != 3 {
		return result, errors.New("rotation signatures/metadata missing")
	}
	err = json.Unmarshal(raw, &result)
	return result, err
}

type keyEpoch struct {
	key   ed25519.PublicKey
	after uint64
}

func KeyFingerprint(key ed25519.PublicKey) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}

func rotationMetadata(raw []byte) (RotationMetadata, error) {
	var m RotationMetadata
	if len(raw) == 0 || len(raw) > 4096 {
		return m, errors.New("rotation metadata bounds rejected")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return m, errors.New("rotation metadata object required")
	}
	seen := map[string]bool{}
	for d.More() {
		token, e := d.Token()
		if e != nil {
			return m, e
		}
		name, ok := token.(string)
		if !ok || seen[name] {
			return m, errors.New("duplicate rotation field")
		}
		seen[name] = true
		var value json.RawMessage
		if e = d.Decode(&value); e != nil {
			return m, e
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&m); err != nil {
		return m, err
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return m, errors.New("trailing rotation data")
	}
	// Reject encoding/json's case-insensitive field aliases as well.
	allowed := map[string]bool{"schema": true, "component": true, "generation": true, "after_sequence": true, "previous_fingerprint": true, "new_public_key": true, "expires": true}
	for name := range seen {
		if !allowed[name] {
			return m, errors.New("noncanonical rotation field")
		}
	}
	return m, nil
}

func verifyRotation(rotation Rotation, old ed25519.PublicKey, component string, generation, after uint64, now time.Time) (RotationMetadata, ed25519.PublicKey, error) {
	m, err := rotationMetadata(rotation.Metadata)
	if err != nil {
		return m, nil, err
	}
	next, err := base64.StdEncoding.DecodeString(m.NewPublicKey)
	if err != nil || len(next) != ed25519.PublicKeySize || m.Schema != 1 || m.Component != component || generation == ^uint64(0) || m.Generation != generation+1 || m.AfterSequence <= after || m.PreviousFingerprint != KeyFingerprint(old) || bytes.Equal(old, next) {
		return m, nil, errors.New("rotation identity/generation/cutover rejected")
	}
	if !m.Expires.After(now) {
		return m, nil, ErrExpired
	}
	if !ed25519.Verify(old, rotation.Metadata, rotation.OldSignature) || !ed25519.Verify(next, rotation.Metadata, rotation.NewSignature) {
		return m, nil, ErrSignature
	}
	return m, next, nil
}

func keySchedule(anchor ed25519.PublicKey, component string, proof []Rotation) ([]keyEpoch, error) {
	if len(anchor) != ed25519.PublicKeySize || len(proof) > 64 {
		return nil, ErrSignature
	}
	epochs := []keyEpoch{{key: anchor}}
	seen := map[string]bool{KeyFingerprint(anchor): true}
	var generation, after uint64
	for _, rotation := range proof {
		m, next, err := verifyRotation(rotation, epochs[len(epochs)-1].key, component, generation, after, time.Time{})
		if err != nil {
			return nil, err
		}
		fingerprint := KeyFingerprint(next)
		if seen[fingerprint] {
			return nil, errors.New("previous signing key cannot be re-enrolled")
		}
		seen[fingerprint] = true
		epochs = append(epochs, keyEpoch{key: next, after: m.AfterSequence})
		generation, after = m.Generation, m.AfterSequence
	}
	return epochs, nil
}

// KeyForProof verifies continuity from an externally enrolled anchor. Sequence
// zero selects the current writer; a positive sequence selects its historical key.
func KeyForProof(anchor ed25519.PublicKey, component string, sequence uint64, proof []Rotation) (ed25519.PublicKey, error) {
	epochs, err := keySchedule(anchor, component, proof)
	if err != nil {
		return nil, err
	}
	return append(ed25519.PublicKey(nil), keyAt(epochs, sequence)...), nil
}

func keyAt(epochs []keyEpoch, sequence uint64) ed25519.PublicKey {
	if len(epochs) == 0 {
		return nil
	}
	selected := epochs[0].key
	for _, epoch := range epochs[1:] {
		if sequence == 0 || sequence > epoch.after {
			selected = epoch.key
		}
	}
	return selected
}

func (s *Store) proofs(state storeState) (map[string][]Rotation, error) {
	if len(state.Rotations) > 256 {
		return nil, errors.New("rotation history budget exceeded")
	}
	proofs := map[string][]Rotation{}
	for _, rotation := range state.Rotations {
		m, err := rotationMetadata(rotation.Metadata)
		if err != nil {
			return nil, err
		}
		if _, ok := s.keys[m.Component]; !ok {
			return nil, ErrSignature
		}
		proofs[m.Component] = append(proofs[m.Component], rotation)
	}
	for component, proof := range proofs {
		if _, err := keySchedule(s.keys[component], component, proof); err != nil {
			return nil, err
		}
		m, _ := rotationMetadata(proof[len(proof)-1].Metadata)
		if state.Components[component].Sequence < m.AfterSequence {
			return nil, errors.New("rotation cutover exceeds retained active sequence")
		}
	}
	return proofs, nil
}

// SigningIdentity returns the currently authorized key plus its complete proof;
// the original owner-enrolled root is never silently replaced in configuration.
func (s *Store) SigningIdentity(ctx context.Context, component string) (ed25519.PublicKey, []Rotation, error) {
	unlock, err := s.lock(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	state, err := s.readState()
	if err != nil {
		return nil, nil, err
	}
	proofs, err := s.proofs(state)
	if err != nil {
		return nil, nil, err
	}
	proof := proofs[component]
	key, err := KeyForProof(s.keys[component], component, 0, proof)
	// Proof bytes must not alias mutable Store internals/caller values.
	raw, _ := json.Marshal(proof)
	var copy []Rotation
	json.Unmarshal(raw, &copy)
	return key, copy, err
}

// RotateKey is explicit, dual-signed and serialized against source readers and
// installers. It retains active data and every old receipt in the same state commit.
func (s *Store) RotateKey(ctx context.Context, component string, rotation Rotation, confirmedFingerprint string, now time.Time) error {
	rotation = Rotation{Metadata: append([]byte(nil), rotation.Metadata...), OldSignature: append([]byte(nil), rotation.OldSignature...), NewSignature: append([]byte(nil), rotation.NewSignature...)}
	release, err := lockUsage(ctx, s.root, true)
	if err != nil {
		return err
	}
	defer release()
	unlock, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	state, err := s.readState()
	if err != nil {
		return err
	}
	proofs, err := s.proofs(state)
	if err != nil {
		return err
	}
	proof := proofs[component]
	old, err := KeyForProof(s.keys[component], component, 0, proof)
	if err != nil {
		return err
	}
	var generation, after uint64
	if len(proof) > 0 {
		m, _ := rotationMetadata(proof[len(proof)-1].Metadata)
		generation, after = m.Generation, m.AfterSequence
	}
	m, next, err := verifyRotation(rotation, old, component, generation, after, now)
	if err != nil {
		return err
	}
	if confirmedFingerprint == "" || confirmedFingerprint != KeyFingerprint(next) || m.AfterSequence != state.Components[component].Sequence {
		return errors.New("reviewed fingerprint or exact active cutover mismatched")
	}
	state.Rotations = append(state.Rotations, rotation)
	if _, err = s.proofs(state); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return s.commit(state)
}
