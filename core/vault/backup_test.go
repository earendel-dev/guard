package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func backupFixture(t *testing.T, data []byte, edit func(*Backup)) (*Vault, string) {
	t.Helper()
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	v, err := New(filepath.Join(dir, "cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	b, err := v.PutBackup(context.Background(), bytes.NewReader(data), int64(len(data)), "OPAQUE_BACKUP")
	if err != nil {
		t.Fatal(err)
	}
	b.Complete = true
	if edit != nil {
		edit(&b)
	}
	raw, _ := json.Marshal(b)
	if err = v.Put("backup.json", raw); err != nil {
		t.Fatal(err)
	}
	if _, err = v.Finalize(); err != nil {
		t.Fatal(err)
	}
	return v, filepath.Join(keys, v.ID+".key")
}

func TestBackupStreamingRestorationAndSourcePreservation(t *testing.T) {
	// Cross the previous 32 MiB individual-artifact boundary without keeping
	// encrypted chunks or reconstructed originals in a whole-file memory map.
	data := bytes.Repeat([]byte("opaque synthetic encrypted backup marker\x00"), 850000)
	v, key := backupFixture(t, data, nil)
	original, err := Verify(v.Root)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "restored")
	r, err := RestoreBackup(context.Background(), v.Root, key, dest, true)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if r.Status != "COMPLETE" || r.Bytes != int64(len(data)) || r.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal(r)
	}
	f, err := os.Open(filepath.Join(dest, "original-backup.bin"))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	f.Close()
	if err != nil || hex.EncodeToString(h.Sum(nil)) != r.SHA256 {
		t.Fatal("restored bytes differ", err)
	}
	raw, err := os.ReadFile(filepath.Join(dest, ".guard-backup-recovery.json"))
	if err != nil || !bytes.Contains(raw, []byte(`"COMPLETE"`)) {
		t.Fatal("completion receipt absent", err)
	}
	after, err := Verify(v.Root)
	if err != nil || original.Signature != after.Signature {
		t.Fatal("source changed", err)
	}
	if _, err = RestoreBackup(context.Background(), v.Root, key, dest, true); err == nil {
		t.Fatal("existing output overwritten")
	}
	if err = Export(v.Root, filepath.Join(t.TempDir(), "complete.zip")); err != nil {
		t.Fatal("encrypted full export failed", err)
	}
}

func TestBackupInvalidAuthenticatedIndexesNeverRestore(t *testing.T) {
	for name, edit := range map[string]func(*Backup){
		"incomplete":       func(b *Backup) { b.Complete = false },
		"reordered":        func(b *Backup) { b.Chunks[0] = "backup.0001.bin" },
		"missing":          func(b *Backup) { b.Chunks = nil },
		"wrong-size":       func(b *Backup) { b.Size++ },
		"too-large":        func(b *Backup) { b.Size = MaxBackupSize + 1 },
		"bad-hash":         func(b *Backup) { b.SHA256 = strings.Repeat("f", 64) },
		"claimed-analysis": func(b *Backup) { b.ContentAssessment = "CLEAN" },
	} {
		t.Run(name, func(t *testing.T) {
			v, key := backupFixture(t, []byte("synthetic encrypted source"), edit)
			dest := filepath.Join(t.TempDir(), "output")
			r, err := RestoreBackup(context.Background(), v.Root, key, dest, true)
			if err == nil || r.Status == "COMPLETE" {
				t.Fatal("invalid index accepted", r)
			}
			if _, err = os.Stat(filepath.Join(dest, ".guard-backup-recovery.json")); !os.IsNotExist(err) {
				t.Fatal("failed restore has completion receipt", err)
			}
		})
	}
}

func TestBackupRecoveryFromDirectIOSImport(t *testing.T) {
	for _, outcome := range []string{"exact", "filesystem", "filesystem-wrong-format", "incomplete", "wrong-format", "wrong-name", "wrong-size", "wrong-digest"} {
		t.Run(outcome, func(t *testing.T) {
			dir := t.TempDir()
			keys := filepath.Join(dir, "keys")
			v, err := New(filepath.Join(dir, "cases"), keys)
			if err != nil {
				t.Fatal(err)
			}
			data := []byte("inert saved archive bytes")
			// A partial import can have a complete original. Member parsing is
			// irrelevant to recovery, and the member bytes are never used.
			chunk := ImportedZIPChunkName(0)
			if err := v.Put(chunk, data); err != nil {
				t.Fatal(err)
			}
			if err := v.Put("qf.0000.bin", data); err != nil {
				t.Fatal(err)
			}
			format, indexArtifact, outputFile := "IOS_BACKUP", "ios.import.json", "original-backup.bin"
			b := Backup{Complete: true, Size: int64(len(data)), SHA256: hash(data), Chunks: []string{chunk}}
			switch outcome {
			case "filesystem":
				format, indexArtifact, outputFile = "IOS_FILESYSTEM", "ios-filesystem.import.json", "original-ios-filesystem.zip"
			case "filesystem-wrong-format":
				indexArtifact = "ios-filesystem.import.json"
			case "incomplete":
				b.Complete = false
			case "wrong-format":
				format = "ANDROIDQF"
			case "wrong-name":
				b.Chunks[0] = "qf.0000.bin"
			case "wrong-size":
				b.Size++
			case "wrong-digest":
				b.SHA256 = strings.Repeat("f", 64)
			}
			raw, err := json.Marshal(map[string]any{"format": format, "complete": false, "container": b})
			if err != nil {
				t.Fatal(err)
			}
			if err = v.Put(indexArtifact, raw); err != nil {
				t.Fatal(err)
			}
			if _, err = v.Finalize(); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(dir, "output")
			key := filepath.Join(keys, v.ID+".key")
			receipt, err := RestoreBackup(t.Context(), v.Root, key, dest, true)
			if outcome == "exact" || outcome == "filesystem" {
				if err != nil || receipt.Status != "COMPLETE" || receipt.SHA256 != hash(data) {
					t.Fatal(receipt, err)
				}
				got, err := os.ReadFile(filepath.Join(dest, outputFile))
				if err != nil || !bytes.Equal(got, data) {
					t.Fatal("original bytes differ", err)
				}
				return
			}
			if err == nil || receipt.Status == "COMPLETE" {
				t.Fatal("invalid original archive mapping accepted", receipt)
			}
			if _, err = os.Stat(filepath.Join(dest, ".guard-backup-recovery.json")); !os.IsNotExist(err) {
				t.Fatal("failed recovery has completion receipt", err)
			}
		})
	}
}

func TestBackupRecoveryConsentCancellationKeysAndContainment(t *testing.T) {
	v, key := backupFixture(t, []byte("synthetic opaque source"), nil)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name, key, dest string
		ctx             context.Context
		consent         bool
	}{
		{"consent", key, filepath.Join(t.TempDir(), "no-consent"), context.Background(), false},
		{"cancelled", key, filepath.Join(t.TempDir(), "cancelled"), cancelled, true},
		{"inside-case", key, filepath.Join(v.Root, "output"), context.Background(), true},
		{"inside-keys", key, filepath.Join(filepath.Dir(key), "output"), context.Background(), true},
		{"bad-key", filepath.Join(t.TempDir(), "absent.key"), filepath.Join(t.TempDir(), "wrong-key"), context.Background(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := RestoreBackup(tc.ctx, v.Root, tc.key, tc.dest, tc.consent); err == nil {
				t.Fatal("unsafe restore accepted")
			}
			if _, err := os.Stat(tc.dest); !os.IsNotExist(err) {
				t.Fatal("failed preflight created output", err)
			}
		})
	}
	path := filepath.Join(v.Root, "backup.0000.bin.sealed")
	raw, _ := os.ReadFile(path)
	raw[len(raw)-1] ^= 1
	os.WriteFile(path, raw, 0600)
	if _, err := RestoreBackup(context.Background(), v.Root, key, filepath.Join(t.TempDir(), "corrupt"), true); err == nil {
		t.Fatal("corrupt chunk accepted")
	}
}

type cancellingBackupReader struct {
	cancel    context.CancelFunc
	remaining int
}

func (r *cancellingBackupReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		r.cancel()
		return 0, context.Canceled
	}
	n := min(len(p), r.remaining)
	clear(p[:n])
	r.remaining -= n
	return n, nil
}

func TestBackupPutBoundsShortGrowthAndInterruptedPrefix(t *testing.T) {
	for name, size := range map[string]int64{"negative": -1, "oversized": MaxBackupSize + 1} {
		t.Run(name, func(t *testing.T) {
			v, _ := New(filepath.Join(t.TempDir(), "cases"), filepath.Join(t.TempDir(), "keys"))
			if _, err := v.PutBackup(context.Background(), strings.NewReader(""), size, "OPAQUE_BACKUP"); err == nil {
				t.Fatal("bad size accepted")
			}
		})
	}
	for _, data := range []string{"short", "grew beyond"} {
		v, _ := New(filepath.Join(t.TempDir(), "cases"), filepath.Join(t.TempDir(), "keys"))
		if _, err := v.PutBackup(context.Background(), strings.NewReader(data), 7, "OPAQUE_BACKUP"); err == nil {
			t.Fatal("source size contradiction accepted")
		}
	}
	v, _ := New(filepath.Join(t.TempDir(), "cases"), filepath.Join(t.TempDir(), "keys"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b, err := v.PutBackup(ctx, &cancellingBackupReader{cancel, BackupChunkSize}, 2*BackupChunkSize, "ANDROID_BACKUP")
	if !errors.Is(err, context.Canceled) || len(b.Chunks) != 1 || b.Complete {
		t.Fatal("interrupted prefix lost or marked complete", b, err)
	}
	if _, err = os.Stat(filepath.Join(v.Root, b.Chunks[0]+".sealed")); err != nil {
		t.Fatal(err)
	}
}

type cancelAfterBackupOutput struct {
	context.Context
	path string
}

func (c cancelAfterBackupOutput) Err() error {
	if info, err := os.Stat(c.path); err == nil && info.Size() >= BackupChunkSize {
		return context.Canceled
	}
	return nil
}

func TestBackupRecoveryInterruptedOutputRetainsPrefixWithoutReceipt(t *testing.T) {
	v, key := backupFixture(t, bytes.Repeat([]byte{0x5a}, BackupChunkSize+1), nil)
	dest := filepath.Join(t.TempDir(), "partial")
	ctx := cancelAfterBackupOutput{context.Background(), filepath.Join(dest, "original-backup.bin")}
	r, err := RestoreBackup(ctx, v.Root, key, dest, true)
	if !errors.Is(err, context.Canceled) || r.Status == "COMPLETE" {
		t.Fatal(r, err)
	}
	info, e := os.Stat(ctx.path)
	if e != nil || info.Size() != BackupChunkSize {
		t.Fatal("partial output lost", e)
	}
	if _, e = os.Stat(filepath.Join(dest, ".guard-backup-recovery.json")); !os.IsNotExist(e) {
		t.Fatal("partial output has success receipt", e)
	}
}
