// Package updates verifies signed offline metadata without installing untrusted code.
package updates

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"
)

// ErrExpired identifies metadata that must not supply active intelligence.
var ErrExpired = errors.New("update metadata expired")

// ErrRollback identifies a non-increasing publisher sequence.
var ErrRollback = errors.New("update rollback sequence rejected")
var ErrSignature = errors.New("update signature invalid")
var ErrIntegrity = errors.New("update hash mismatch")

// Metadata binds a monotonically increasing release sequence to a payload.
type Metadata struct {
	Schema    int       `json:"schema"`
	Sequence  uint64    `json:"sequence"`
	Expires   time.Time `json:"expires"`
	SHA256    string    `json:"sha256"`
	License   string    `json:"license"`
	Component string    `json:"component"`
}

// Verify rejects rollback, expiry, unknown components, modified payloads and bad signatures.
// Trust keys and the persisted highest accepted sequence must come from independent storage.
func Verify(metadata, payload, signature []byte, key ed25519.PublicKey, component string, previous uint64, now time.Time) (Metadata, error) {
	m, err := VerifyMetadata(metadata, signature, key, component, previous, now)
	if err != nil {
		return m, err
	}
	if len(payload) > 32<<20 {
		return m, errors.New("update payload exceeds limit")
	}
	h := sha256.Sum256(payload)
	if hex.EncodeToString(h[:]) != m.SHA256 {
		return m, ErrIntegrity
	}
	return m, nil
}

// VerifyMetadata authenticates policy before a downloader requests an untrusted payload.
func VerifyMetadata(metadata, signature []byte, key ed25519.PublicKey, component string, previous uint64, now time.Time) (Metadata, error) {
	var m Metadata
	if len(key) != ed25519.PublicKeySize || len(metadata) > 64<<10 || !ed25519.Verify(key, metadata, signature) {
		return m, ErrSignature
	}
	keys := json.NewDecoder(bytes.NewReader(metadata))
	first, err := keys.Token()
	if err != nil || first != json.Delim('{') {
		return m, errors.New("update metadata must be an object")
	}
	seen := map[string]bool{}
	for keys.More() {
		token, err := keys.Token()
		if err != nil {
			return m, err
		}
		name, ok := token.(string)
		if !ok || seen[name] {
			return m, errors.New("duplicate update metadata field rejected")
		}
		seen[name] = true
		var value json.RawMessage
		if err = keys.Decode(&value); err != nil {
			return m, err
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(metadata))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(&m); e != nil {
		return m, e
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return m, errors.New("trailing update metadata rejected")
	}
	if m.Schema != 1 || m.Component != component || m.License == "" || len(m.SHA256) != 64 {
		return m, errors.New("update metadata rejected")
	}
	if _, err := hex.DecodeString(m.SHA256); err != nil {
		return m, errors.New("invalid update SHA256")
	}
	if m.Sequence <= previous {
		return m, ErrRollback
	}
	if !m.Expires.After(now) {
		return m, ErrExpired
	}
	return m, nil
}
