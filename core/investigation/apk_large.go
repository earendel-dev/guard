package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/storage"
	"github.com/earendel-dev/guard/core/vault"
)

// The retry preserves the unmodified transport, including its dd footer.
// PayloadSHA256 and PayloadBytes identify the independently validated APK region.
type largeAPKReceipt struct {
	Schema         int      `json:"schema"`
	Package        string   `json:"package"`
	Path           string   `json:"path"`
	InitialReceipt string   `json:"initial_transport_receipt"`
	InitialBytes   int64    `json:"initial_payload_bytes"`
	InitialSHA256  string   `json:"initial_payload_sha256"`
	InitialAtLimit bool     `json:"initial_remote_limit_reached"`
	TransportBytes int64    `json:"transport_bytes"`
	TransportSHA   string   `json:"transport_sha256"`
	Chunks         []string `json:"chunks"`
	PayloadBytes   int64    `json:"payload_bytes,omitempty"`
	PayloadSHA256  string   `json:"payload_sha256,omitempty"`
	Complete       bool     `json:"complete"`
	Reason         string   `json:"reason"`
	Stderr         string   `json:"stderr,omitempty"`
}

// Leave room for ordinary capture, scanner evidence and the signed report.
const reserveAPKCaseEntries = 5*maxAPKFiles + 4*maxDEXFiles + 4096

var errAPKChunkLimit = errors.New("large APK exceeded the available case inventory")

type largeAPKSink struct {
	v        *vault.Vault
	base     string
	buffer   []byte
	chunks   []string
	limit    int
	bytes    int64
	storeErr error
	account  *apkTransportAccounting
}

func (sink *largeAPKSink) Write(data []byte) (int, error) {
	accepted := 0
	for len(data) > 0 {
		if len(sink.chunks) >= sink.limit {
			return accepted, errAPKChunkLimit
		}
		n := min(len(data), vault.BackupChunkSize-len(sink.buffer))
		sink.buffer = append(sink.buffer, data[:n]...)
		sink.bytes += int64(n)
		accepted += n
		data = data[n:]
		if len(sink.buffer) == vault.BackupChunkSize {
			if err := sink.flush(); err != nil {
				return accepted, err
			}
		}
	}
	return accepted, nil
}

func (sink *largeAPKSink) flush() error {
	if sink.storeErr != nil || len(sink.buffer) == 0 {
		return sink.storeErr
	}
	available, err := storage.AvailableBytes(sink.v.Root)
	if err != nil || available < apkFinalizationReserve+uint64(len(sink.buffer))+4096 {
		sink.storeErr = errors.New("available case storage cannot safely retain another APK chunk")
		return sink.storeErr
	}
	name := fmt.Sprintf("%s.%04d.bin", sink.base, len(sink.chunks))
	if err := sink.v.Put(name, sink.buffer); err != nil {
		sink.storeErr = err
		return err
	}
	sink.chunks = append(sink.chunks, name)
	sink.account.accept(sink.buffer)
	clear(sink.buffer)
	sink.buffer = sink.buffer[:0]
	return nil
}

func preserveLargeAPK(ctx context.Context, serial, source, name string, b *broker.Broker, v *vault.Vault, r *model.Report, log *audit.Log, prefix []byte, initialLimited bool, index int) (*apkFile, error) {
	base := fmt.Sprintf("apk.large.%04d", index)
	receipt := largeAPKReceipt{Schema: 1, Package: name, Path: source, InitialReceipt: fmt.Sprintf("apk.%04d.transport.json", index),
		InitialBytes: int64(len(prefix)), InitialSHA256: fmt.Sprintf("%x", sha256.Sum256(prefix)), InitialAtLimit: initialLimited}
	check := model.Check{ID: fmt.Sprintf("apk-large-%04d", index), Status: "PARTIAL", Artifact: base + ".json", Tool: "guard-apk/1"}
	sink := &largeAPKSink{v: v, base: base, buffer: make([]byte, 0, vault.BackupChunkSize), limit: vault.MaxCaseEntries - reserveAPKCaseEntries - len(v.Entries),
		account: newAPKTransportAccounting(receipt.InitialBytes)}
	defer func() { clear(sink.buffer) }()
	var result process.Result
	if sink.limit <= (len(prefix)+vault.BackupChunkSize-1)/vault.BackupChunkSize {
		result.Err = errAPKChunkLimit
	} else {
		result = b.StreamAPK(ctx, serial, source, sink)
	}
	// Retain the last captured bytes even after a cancellation or a transport error.
	sinkErr := sink.flush()
	receipt.Chunks = sink.chunks
	if len(result.Stderr) > 0 {
		receipt.Stderr = base + ".stderr.txt"
		if err := v.Put(receipt.Stderr, result.Stderr); err != nil {
			return nil, err
		}
	}
	sink.account.finish(ctx, &receipt)
	switch {
	case ctx.Err() != nil:
		receipt.Reason = "The large APK read was cancelled. Captured bytes are retained."
	case sinkErr != nil || receipt.TransportBytes != sink.bytes:
		receipt.Reason = "Case storage stopped the large APK read. Encrypted chunks already written are retained."
	case errors.Is(result.Err, errAPKChunkLimit):
		receipt.Reason = "The case has insufficient space in its signed inventory for this APK. Captured bytes are retained."
	case errors.Is(result.Err, process.ErrBinaryStreamStalled):
		receipt.Reason = "The device stopped sending APK bytes. Captured bytes are retained."
	case result.Err != nil || result.Truncated || len(result.Stderr) != 0:
		receipt.Reason = "The large APK transport did not finish successfully. Captured bytes are retained."
	case receipt.PayloadSHA256 == "":
		receipt.Reason = "The large APK transport could not be matched to the first read and a verified end of file. Captured bytes are retained."
	default:
		receipt.Complete = true
		receipt.Reason = "The full APK was preserved in encrypted chunks. Derived code and whole-file analysis have separate coverage."
		check.Status = "COMPLETED"
		check.ReasonCode = "APK_LARGE_PRESERVED"
	}
	check.Reason = receipt.Reason
	raw, err := json.Marshal(receipt)
	if err != nil {
		return nil, err
	}
	if err := recordAPK(v, r, log, check, raw); err != nil || !receipt.Complete {
		return nil, err
	}
	return &apkFile{Artifact: check.Artifact, SHA256: receipt.PayloadSHA256, Size: int(receipt.PayloadBytes), Package: name, Source: source,
		TransportSHA256: receipt.TransportSHA, Large: &largeAPKPayload{Chunks: receipt.Chunks, TransportBytes: receipt.TransportBytes, ReceiptSHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}}, nil
}

func accountLargeAPK(ctx context.Context, v *vault.Vault, receipt *largeAPKReceipt) error {
	account := newAPKTransportAccounting(receipt.InitialBytes)
	for _, chunk := range receipt.Chunks {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := v.ReadVerified(chunk)
		if err != nil {
			return err
		}
		account.accept(data)
		clear(data)
	}
	account.finish(ctx, receipt)
	return ctx.Err()
}

// APK transport accounting holds only the potential final dd footer back from
// the payload digest. Bytes enter the live calculation after encryption.
type apkTransportAccounting struct {
	transport, payload, comparison hash.Hash
	bytes, prefixRemaining         int64
	tail                           []byte
}

func newAPKTransportAccounting(prefixBytes int64) *apkTransportAccounting {
	return &apkTransportAccounting{transport: sha256.New(), payload: sha256.New(), comparison: sha256.New(), prefixRemaining: prefixBytes}
}

func (a *apkTransportAccounting) accept(data []byte) {
	a.bytes += int64(len(data))
	a.transport.Write(data)
	n := min(a.prefixRemaining, int64(len(data)))
	a.comparison.Write(data[:n])
	a.prefixRemaining -= n
	if len(data) >= 1024 {
		a.payload.Write(a.tail)
		a.payload.Write(data[:len(data)-1024])
		a.tail = append(a.tail[:0], data[len(data)-1024:]...)
		return
	}
	a.tail = append(a.tail, data...)
	if extra := len(a.tail) - 1024; extra > 0 {
		a.payload.Write(a.tail[:extra])
		copy(a.tail, a.tail[extra:])
		a.tail = a.tail[:1024]
	}
}

func (a *apkTransportAccounting) finish(ctx context.Context, receipt *largeAPKReceipt) {
	receipt.TransportBytes = a.bytes
	receipt.TransportSHA = hex.EncodeToString(a.transport.Sum(nil))
	payloadSize, _, err := findDDFooter(a.tail, a.bytes, 0)
	if err != nil || ctx.Err() != nil || a.prefixRemaining != 0 || payloadSize < receipt.InitialBytes ||
		!receipt.InitialAtLimit && payloadSize != receipt.InitialBytes || hex.EncodeToString(a.comparison.Sum(nil)) != receipt.InitialSHA256 {
		return
	}
	a.payload.Write(a.tail[:len(a.tail)-int(a.bytes-payloadSize)])
	receipt.PayloadBytes = payloadSize
	receipt.PayloadSHA256 = hex.EncodeToString(a.payload.Sum(nil))
}
