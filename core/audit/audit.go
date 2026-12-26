// Package audit maintains an append-only hash-linked security event stream.
package audit

import (
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/earendel-dev/guard/core/integrity"
	"io"
	"os"
	"sync"
	"time"
)

// Event deliberately excludes arbitrary evidence and sensitive command output.
type Event struct {
	Sequence int       `json:"sequence"`
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"`
	Subject  string    `json:"subject"`
	Status   string    `json:"status"`
	Previous string    `json:"previous"`
	Hash     string    `json:"hash"`
}

// Log owns one case namespace; failures must propagate to the orchestrator.
type Log struct {
	mu   sync.Mutex
	file interface {
		io.Writer
		Sync() error
		Close() error
	}
	path          string
	aead          cipher.AEAD
	header        []byte
	caseID        string
	previousFrame [32]byte
	failed        error
	closed        bool
	previous      string
	sequence      int
	bytes         int
}

// New is a plaintext standalone/legacy writer and refuses existing files.
// Investigation workflows must use the vault's encrypted journal factory.
func New(path string) (*Log, error) {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return nil, e
	}
	return &Log{file: f, path: path}, nil
}

// eventHash hashes the canonical event with its hash field cleared.
func eventHash(e Event) string {
	e.Hash = ""
	data, _ := json.Marshal(e)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Append commits and syncs a mandatory event before returning success.
func (l *Log) Append(kind, subject, status string) error {
	if len(kind) == 0 || len(kind) > 128 || len(subject) > 1024 || len(status) == 0 || len(status) > 128 {
		return errors.New("audit metadata exceeds supported bounds")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return os.ErrClosed
	}
	if l.failed != nil {
		return l.failed
	}
	e := Event{Sequence: l.sequence + 1, At: time.Now().UTC(), Kind: kind, Subject: subject, Status: status, Previous: l.previous}
	e.Hash = eventHash(e)
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if l.sequence >= 20000 || l.bytes+len(data)+1 > 4<<20 {
		return errors.New("audit retention budget reached; no automatic deletion")
	}
	plain := append(data, '\n')
	wire := plain
	if l.aead != nil {
		wire = l.encryptFrame(plain)
	}
	if n, writeErr := l.file.Write(wire); writeErr != nil || n != len(wire) {
		if writeErr == nil {
			writeErr = io.ErrShortWrite
		}
		l.failed = writeErr
		return writeErr
	}
	if err = l.file.Sync(); err != nil {
		l.failed = err
		return err
	}
	if l.aead != nil {
		l.previousFrame = sha256.Sum256(wire)
	}
	l.previous = e.Hash
	l.sequence = e.Sequence
	l.bytes += len(data) + 1
	return nil
}

// Close releases the log handle without discarding prior events.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	err := l.file.Close()
	if err != nil {
		l.failed = err
	}
	return err
}

// Verify detects reordered, modified and internally truncated records.
// A signed case manifest is needed to detect removal of a valid suffix.
func Verify(path string) error {
	data, err := integrity.ReadFileBounded(path, 4<<20)
	if err != nil {
		return err
	}
	_, err = Parse(data)
	return err
}
