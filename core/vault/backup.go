package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/earendel-dev/guard/core/storage"
)

const BackupChunkSize = 8 << 20
const backupCaseReserve = 4096
const MaxBackupSize int64 = (MaxCaseEntries - backupCaseReserve) * BackupChunkSize
const MaxBackupIndexBytes = 4 << 20

// Saved ZIP imports and original-file recovery share this on-disk layout.
const ImportedZIPChunkSize = 32 << 20
const MaxImportedZIPSize = 160 << 20
const MaxAndroidQFZIPSize = MaxChunkedCaseBytes

func ImportedZIPChunkName(index int) string {
	return fmt.Sprintf("qf.zip.%04d.bin", index)
}

const IOSDiagnosticArchive = "IOS_SYSDIAGNOSE"
const IOSBackupFolder = "IOS_BACKUP_FOLDER"
const DiskImage = "DISK_IMAGE"
const IOSFilesystemZIP = "IOS_FILESYSTEM"
const AndroidQFZIP = "ANDROIDQF_ZIP"

// SupportsBackupKind identifies the source labels accepted by the sealed archive format.
func SupportsBackupKind(kind string) bool {
	switch kind {
	case "ANDROID_BACKUP", "IOS_BACKUP", "OPAQUE_BACKUP", IOSDiagnosticArchive, IOSBackupFolder, DiskImage, IOSFilesystemZIP:
		return true
	default:
		return false
	}
}

// Backup describes opaque source bytes. Preservation never implies decryption,
// platform compatibility, acquisition completeness or successful analysis.
type Backup struct {
	Schema            int      `json:"schema"`
	Kind              string   `json:"kind"`
	Complete          bool     `json:"complete"`
	Size              int64    `json:"size"`
	SHA256            string   `json:"sha256"`
	Chunks            []string `json:"chunks"`
	ContentAssessment string   `json:"content_assessment"`
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

// PutBackup streams exact-size bytes into independently authenticated chunks.
// Errors retain encrypted prefix artifacts; the caller must not mark it complete
// until source identity and a second source hash have also been verified.
func (v *Vault) PutBackup(ctx context.Context, reader io.Reader, size int64, kind string) (Backup, error) {
	b := Backup{Schema: 1, Kind: kind, Chunks: []string{}, ContentAssessment: "NOT_ANALYZED"}
	if v.sealed {
		return b, errors.New("case already finalized")
	}
	for _, entry := range v.Entries {
		if strings.HasPrefix(entry.Name, "backup.") {
			return b, errors.New("backup already present")
		}
	}
	if size < 0 || size > MaxBackupSize || !SupportsBackupKind(kind) {
		return b, errors.New("backup size/kind rejected")
	}
	chunks := (size + BackupChunkSize - 1) / BackupChunkSize
	if chunks+int64(len(v.Entries)) > MaxCaseEntries-backupCaseReserve {
		return b, errors.New("insufficient case inventory space for the complete original")
	}
	available, err := storage.AvailableBytes(v.Root)
	if err != nil {
		return b, fmt.Errorf("cannot verify storage for this backup: %w", err)
	}
	if available < uint64(size+chunks*4096+(256<<20)) {
		return b, errors.New("insufficient verified disk space for the complete original and case finalization")
	}
	buffer := make([]byte, BackupChunkSize)
	defer clear(buffer)
	digest := sha256.New()
	r := contextReader{ctx, reader}
	for b.Size < size {
		available, err := storage.AvailableBytes(v.Root)
		if err != nil || available < (256<<20)+BackupChunkSize+4096 {
			return b, errors.New("case storage ran low while preserving the original backup")
		}
		count := min(int64(len(buffer)), size-b.Size)
		n, err := io.ReadFull(r, buffer[:count])
		if n > 0 {
			name := BackupChunkName(len(b.Chunks))
			if e := v.Put(name, buffer[:n]); e != nil {
				return b, e
			}
			b.Chunks = append(b.Chunks, name)
			b.Size += int64(n)
			digest.Write(buffer[:n])
			b.SHA256 = hex.EncodeToString(digest.Sum(nil))
		}
		if err != nil {
			return b, err
		}
	}
	var extra [1]byte
	if err := ctx.Err(); err != nil {
		return b, err
	}
	if n, err := io.ReadFull(r, extra[:]); n != 0 || err != io.EOF {
		return b, errors.New("backup source size changed or read failed")
	}
	b.SHA256 = hex.EncodeToString(digest.Sum(nil))
	return b, ctx.Err()
}

func (v *Vault) backupIndex() (Backup, error) {
	name, format := "", ""
	encryptedIOS := false
	for _, entry := range v.Entries {
		switch entry.Name {
		case "backup.json":
			return v.opaqueBackupIndex()
		case "ios.encrypted-import.json":
			encryptedIOS = true
		case "ios.import.json", "ios-filesystem.import.json", "androidqf.import.json", "samsung.import.json":
			if name != "" {
				return Backup{}, errors.New("case contains ambiguous original ZIP indexes")
			}
			name, format = entry.Name, "IOS_BACKUP"
			if name == "ios-filesystem.import.json" {
				format = "IOS_FILESYSTEM"
			}
			if name == "samsung.import.json" {
				format = "SAMSUNG_BACKUP"
			}
			if name == "androidqf.import.json" {
				format = "ANDROIDQF"
			}
		}
	}
	if name == "" {
		return Backup{}, errors.New("case has no supported original backup index")
	}
	if name == "ios.import.json" && encryptedIOS {
		name = "ios.encrypted-import.json"
	}
	if format == "ANDROIDQF" || format == "SAMSUNG_BACKUP" {
		return v.expandedZIPIndex(name, format)
	}
	return v.iosZIPIndex(name, format)
}

func (v *Vault) expandedZIPIndex(name, format string) (Backup, error) {
	var index struct {
		Format    string  `json:"format"`
		Container *Backup `json:"container"`
	}
	raw, err := v.ReadVerified(name)
	if err != nil {
		return Backup{}, err
	}
	if json.Unmarshal(raw, &index) != nil || index.Format != format || index.Container == nil ||
		!index.Container.Complete || index.Container.Size <= 0 {
		return Backup{}, errors.New("case has no complete original Android ZIP")
	}
	b := *index.Container
	b.Kind = AndroidQFZIP
	if format == "SAMSUNG_BACKUP" {
		b.Kind = format
	}
	return v.validateImportedZIPChunks(b, MaxAndroidQFZIPSize)
}

func (v *Vault) opaqueBackupIndex() (Backup, error) {
	var b Backup
	raw, err := v.ReadVerified("backup.json")
	if err != nil {
		return b, err
	}
	if len(raw) > MaxBackupIndexBytes {
		return b, errors.New("backup index too large")
	}
	if err = json.Unmarshal(raw, &b); err != nil {
		return b, err
	}
	if b.Schema != 1 || !b.Complete || b.ContentAssessment != "NOT_ANALYZED" || !SupportsBackupKind(b.Kind) {
		return b, errors.New("unsupported/incomplete backup index")
	}
	return b, v.validateBackupChunks(b, MaxBackupSize, BackupChunkSize, BackupChunkName)
}

// iosZIPIndex reads the original archive mapping from a direct iOS import. A
// complete archive can exist even when its members could not be imported.
func (v *Vault) iosZIPIndex(name, format string) (Backup, error) {
	var index struct {
		Format     string    `json:"format"`
		Container  *Backup   `json:"container"`
		Projection *struct{} `json:"ios_zip_projection"`
	}
	raw, err := v.ReadVerified(name)
	if err != nil {
		return Backup{}, err
	}
	if len(raw) > 24<<20 || json.Unmarshal(raw, &index) != nil || index.Format != format ||
		index.Container == nil || !index.Container.Complete {
		return Backup{}, errors.New("case has no complete original iOS ZIP")
	}
	b := *index.Container
	if format == IOSFilesystemZIP {
		b.Kind = format
		if index.Projection != nil {
			if b.Size <= MaxImportedZIPSize {
				return Backup{}, errors.New("large iOS ZIP size contradicts its preservation profile")
			}
			return b, v.validateBackupChunks(b, MaxBackupSize, BackupChunkSize, BackupChunkName)
		}
	}
	return b, v.validateBackupChunks(b, MaxAndroidQFZIPSize, ImportedZIPChunkSize, ImportedZIPChunkName)
}

func (v *Vault) validateImportedZIPChunks(b Backup, maxSize int64) (Backup, error) {
	names := make(map[string]bool, len(b.Chunks))
	for _, name := range b.Chunks {
		if names[name] {
			return Backup{}, errors.New("duplicate original ZIP chunk")
		}
		names[name] = true
	}
	return b, v.validateBackupChunks(b, maxSize, ImportedZIPChunkSize, func(i int) string { return b.Chunks[i] })
}

func BackupChunkName(index int) string { return fmt.Sprintf("backup.%04d.bin", index) }

func (v *Vault) validateBackupChunks(b Backup, maxSize, chunkSize int64, nameAt func(int) string) error {
	if b.Size < 0 || b.Size > maxSize || len(b.SHA256) != 64 {
		return errors.New("backup size or digest rejected")
	}
	if _, err := hex.DecodeString(b.SHA256); err != nil {
		return err
	}
	if int64(len(b.Chunks)) != (b.Size+chunkSize-1)/chunkSize {
		return errors.New("backup chunk count mismatched")
	}
	entries := map[string]Entry{}
	for _, entry := range v.Entries {
		entries[entry.Name] = entry
	}
	for i, name := range b.Chunks {
		entry, ok := entries[name]
		want := min(chunkSize, b.Size-int64(i)*chunkSize)
		if !ok || name != nameAt(i) || int64(entry.Size) != want {
			return errors.New("backup chunk mapping rejected")
		}
	}
	return nil
}

type BackupRecovery struct {
	Schema         int    `json:"schema"`
	CaseID         string `json:"case_id"`
	Status         string `json:"status"`
	Bytes          int64  `json:"bytes"`
	SHA256         string `json:"sha256"`
	ManifestSHA256 string `json:"original_manifest_sha256"`
}

// RestoreBackup reconstructs an opaque file, imported ZIP or folder TAR in a fresh private directory.
// Only the last-written receipt establishes completion. Failed output is retained.
func RestoreBackup(ctx context.Context, root, key, destination string, consent bool) (BackupRecovery, error) {
	receipt := BackupRecovery{Schema: 1, Status: "INCOMPLETE"}
	if !consent {
		return receipt, errors.New("specific local plaintext recovery consent required")
	}
	if err := ctx.Err(); err != nil {
		return receipt, err
	}
	canonical, key, destination, err := checkedRecoveryPaths(root, key, destination)
	if err != nil {
		return receipt, err
	}
	v, err := OpenContext(ctx, canonical, key)
	if err != nil {
		return receipt, err
	}
	b, err := v.backupIndex()
	if err != nil {
		return receipt, err
	}
	manifest, err := readBounded(filepath.Join(canonical, "manifest.json"), MaxManifestBytes)
	if err != nil {
		return receipt, err
	}
	var original Manifest
	if json.Unmarshal(manifest, &original) != nil || original.Signature != v.ManifestSignature() {
		return receipt, errors.New("source manifest changed")
	}
	receipt.CaseID = v.ID
	if err = ctx.Err(); err != nil {
		return receipt, err
	}
	if err = checkRecoverySpace(destination, uint64(b.Size)+uint64(len(manifest)), 3); err != nil {
		return receipt, err
	}
	if err = os.Mkdir(destination, 0700); err != nil {
		return receipt, err
	}
	if err = restrictDirectory(destination); err != nil {
		return receipt, err
	}
	name := "original-backup.bin"
	if b.Kind == IOSBackupFolder {
		name = "backup-folder.tar"
	} else if b.Kind == DiskImage {
		name = "original-image.img"
	} else if b.Kind == IOSFilesystemZIP {
		name = "original-ios-filesystem.zip"
	} else if b.Kind == AndroidQFZIP {
		name = "original-androidqf.zip"
	} else if b.Kind == "SAMSUNG_BACKUP" {
		name = "original-samsung.zip"
	}
	output, err := os.OpenFile(filepath.Join(destination, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return receipt, err
	}
	defer output.Close()
	digest := sha256.New()
	for _, name := range b.Chunks {
		if err = ctx.Err(); err != nil {
			return receipt, err
		}
		data, e := v.ReadVerified(name)
		if e != nil {
			return receipt, e
		}
		n, writeErr := io.MultiWriter(output, digest).Write(data)
		e = writeErr
		receipt.Bytes += int64(n)
		clear(data)
		if e != nil {
			return receipt, e
		}
	}
	if receipt.Bytes != b.Size || hex.EncodeToString(digest.Sum(nil)) != b.SHA256 {
		return receipt, errors.New("reconstructed backup size/hash mismatch")
	}
	if err = output.Sync(); err != nil {
		return receipt, err
	}
	if err = output.Close(); err != nil {
		return receipt, err
	}
	final, err := VerifyContext(ctx, canonical)
	if err != nil {
		return receipt, err
	}
	if final.Signature != v.ManifestSignature() {
		return receipt, errors.New("source changed during backup recovery")
	}
	if err = exclusiveWrite(filepath.Join(destination, ".guard-original-manifest.json"), manifest); err != nil {
		return receipt, err
	}
	receipt.SHA256 = b.SHA256
	receipt.ManifestSHA256 = hash(manifest)
	completed := receipt
	completed.Status = "COMPLETE"
	raw, _ := json.MarshalIndent(completed, "", "  ")
	if err = ctx.Err(); err != nil {
		return receipt, err
	}
	if err = exclusiveWrite(filepath.Join(destination, ".guard-backup-recovery.json"), raw); err != nil {
		return receipt, err
	}
	return completed, nil
}
