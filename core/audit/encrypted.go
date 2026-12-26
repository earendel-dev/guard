package audit

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"github.com/earendel-dev/guard/core/integrity"
)

const journalMagic = "PGAUD01\n"
const journalHeaderSize = len(journalMagic) + 32
const journalLimit = 6 << 20

func journalCipher(key []byte, caseID string) (cipher.AEAD, error) {
	decoded, err := hex.DecodeString(caseID)
	if len(key) != 32 || err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != caseID {
		return nil, errors.New("invalid journal key or case identity")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// NewEncrypted writes no plaintext events. The caller supplies a domain-separated
// case journal key, never a key copied into case storage or worker input.
func NewEncrypted(path string, key []byte, caseID string) (*Log, error) {
	aead, err := journalCipher(key, caseID)
	if err != nil {
		return nil, err
	}
	header := make([]byte, journalHeaderSize)
	copy(header, journalMagic)
	if _, err = rand.Read(header[len(journalMagic):]); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	if n, err := file.Write(header); err != nil || n != len(header) {
		file.Close()
		if err == nil {
			err = io.ErrShortWrite
		}
		return nil, err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return nil, err
	}
	return &Log{file: file, path: path, aead: aead, header: header, caseID: caseID}, nil
}

func frameAAD(header []byte, caseID string, sequence int, previous [32]byte) []byte {
	aad := append([]byte{}, header...)
	aad = append(aad, caseID...)
	aad = binary.BigEndian.AppendUint64(aad, uint64(sequence))
	return append(aad, previous[:]...)
}

func (l *Log) encryptFrame(plain []byte) []byte {
	sealed := l.aead.Seal(nil, nil, plain, frameAAD(l.header, l.caseID, l.sequence+1, l.previousFrame))
	wire := binary.BigEndian.AppendUint32(nil, uint32(len(sealed)))
	return append(wire, sealed...)
}

// PendingInspection authenticates available records, not a final case inventory.
// Even a valid frame boundary cannot prove that a valid suffix was not removed.
type PendingInspection struct {
	CaseID           string   `json:"case_id"`
	Status           string   `json:"status"`
	TailStatus       string   `json:"tail_status"`
	Complete         bool     `json:"complete"`
	CiphertextSHA256 string   `json:"ciphertext_sha256"`
	Events           []Event  `json:"events"`
	Limitations      []string `json:"limitations"`
}

func decodeJournal(data []byte, aead cipher.AEAD, caseID string, allowPrefix bool) ([]byte, string, error) {
	if len(data) < journalHeaderSize || len(data) > journalLimit || !bytes.Equal(data[:len(journalMagic)], []byte(journalMagic)) {
		return nil, "", errors.New("invalid bounded encrypted journal header")
	}
	header := data[:journalHeaderSize]
	position, count := journalHeaderSize, 0
	var previous [32]byte
	plain := []byte{}
	tail := "FRAME_BOUNDARY_UNANCHORED"
	for position < len(data) {
		start := position
		if len(data)-position < 4 {
			tail = "TRUNCATED_OR_INVALID_TAIL"
			break
		}
		length := int(binary.BigEndian.Uint32(data[position : position+4]))
		position += 4
		if length <= aead.Overhead() || length > 16<<10 || length > len(data)-position || count >= 20000 {
			tail = "TRUNCATED_OR_INVALID_TAIL"
			break
		}
		record, err := aead.Open(nil, nil, data[position:position+length], frameAAD(header, caseID, count+1, previous))
		if err != nil || len(record) == 0 || record[len(record)-1] != '\n' || len(plain)+len(record) > 4<<20 {
			tail = "TRUNCATED_OR_INVALID_TAIL"
			break
		}
		plain = append(plain, record...)
		position += length
		previous = sha256.Sum256(data[start:position])
		count++
	}
	if tail != "FRAME_BOUNDARY_UNANCHORED" && !allowPrefix {
		return nil, tail, errors.New("encrypted journal has an invalid or incomplete tail")
	}
	if events, err := Parse(plain); err != nil || len(events) != count {
		return nil, tail, errors.New("no complete authenticated journal chain")
	}
	return plain, tail, nil
}

// ReadVerified requires a closed, successful writer and the exact expected final
// chain count/hash. No plaintext temporary file is created during finalization.
func (l *Log) ReadVerified() ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed || l.failed != nil {
		return nil, errors.New("audit writer is open or failed")
	}
	limit := int64(4 << 20)
	if l.aead != nil {
		limit = journalLimit
	}
	data, err := integrity.ReadFileBounded(l.path, limit)
	if err != nil {
		return nil, err
	}
	if l.aead != nil {
		if len(data) < journalHeaderSize || !bytes.Equal(data[:journalHeaderSize], l.header) {
			return nil, errors.New("journal identity changed")
		}
		data, _, err = decodeJournal(data, l.aead, l.caseID, false)
		if err != nil {
			return nil, err
		}
	}
	events, err := Parse(data)
	if err != nil || len(events) != l.sequence || events[len(events)-1].Hash != l.previous {
		return nil, errors.New("audit final length or chain identity changed")
	}
	return data, nil
}

// InspectEncrypted reads a stopped journal without changing it or resuming work.
// A valid authenticated prefix is exposed with explicit incomplete-case limits.
func InspectEncrypted(path string, key []byte, caseID string) (PendingInspection, error) {
	inspection := PendingInspection{}
	aead, err := journalCipher(key, caseID)
	if err != nil {
		return inspection, err
	}
	data, err := integrity.ReadFileBounded(path, journalLimit)
	if err != nil {
		return inspection, err
	}
	plain, tail, err := decodeJournal(data, aead, caseID, true)
	if err != nil {
		return inspection, err
	}
	events, err := Parse(plain)
	if err != nil {
		return inspection, err
	}
	sum := sha256.Sum256(data)
	return PendingInspection{CaseID: caseID, Status: "UNFINALIZED", TailStatus: tail,
		CiphertextSHA256: hex.EncodeToString(sum[:]), Events: events,
		Limitations: []string{"Only available authenticated audit events are shown; this is not a verified complete case.", "A valid removed suffix cannot be detected without an independently retained final anchor.", "No acquisition or analysis is resumed; original artifacts, signatures and report completeness are not established by journal inspection."}}, nil
}
