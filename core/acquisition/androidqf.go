// Package acquisition imports existing owner-selected evidence without accessing a device.
package acquisition

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/storage"
	"github.com/earendel-dev/guard/core/vault"
)

// ImportedFile maps exact source bytes to a safe flat encrypted artifact name.
type ImportedFile struct {
	Path          string   `json:"path"`
	ArchivePath   string   `json:"archive_path,omitempty"`
	Artifact      string   `json:"artifact"`
	SHA256        string   `json:"sha256"`
	Size          int64    `json:"size"`
	Mode          string   `json:"mode"`
	Modified      string   `json:"modified"`
	ZIPLogTime    string   `json:"zip_log_time,omitempty"`
	Status        string   `json:"status"`
	Chunks        []string `json:"chunks,omitempty"`
	ReceiptSHA256 string   `json:"chunk_receipt_sha256,omitempty"`
}

// Import records all files; imported artifacts are not assertions about acquisition completeness.
type Import struct {
	Format               string             `json:"format,omitempty"`
	Complete             bool               `json:"complete"`
	Files                []ImportedFile     `json:"files"`
	TotalBytes           int64              `json:"total_bytes"`
	ArchiveSHA256        string             `json:"archive_sha256"`
	SourceSHA256         string             `json:"source_identity_sha256"`
	Container            *Container         `json:"container,omitempty"`
	SourceIntegrity      string             `json:"source_integrity"`
	IOSDecryptionReceipt bool               `json:"ios_decryption_receipt,omitempty"`
	IOSUnlocked          bool               `json:"ios_unlocked,omitempty"`
	IOSUnlockCoverage    *IOSUnlockCoverage `json:"ios_unlock_coverage,omitempty"`
	IOSZIPProjection     *IOSZIPScope       `json:"ios_zip_projection,omitempty"`
}

type IOSUnlockCoverage struct {
	Decoded    int      `json:"decoded"`
	Missing    int      `json:"missing"`
	Unreadable []string `json:"unreadable"`
}

const FormatAndroidQF = "ANDROIDQF"
const FormatIOSBackup = "IOS_BACKUP"
const FormatIOSFilesystem = "IOS_FILESYSTEM"
const FormatBugreport = "ANDROID_BUGREPORT"
const FormatIntrusionLogs = "ANDROID_INTRUSION_LOGS"
const FormatSamsungBackup = "SAMSUNG_BACKUP"
const FormatDiskImageFiles = "DISK_IMAGE_FILES"

// InventoryArtifact distinguishes saved input formats; empty is the older AndroidQF schema.
func (i Import) InventoryArtifact() string {
	if i.Format == FormatDiskImageFiles {
		return "disk-image.files.json"
	}
	if i.Format == FormatSamsungBackup {
		return "samsung.import.json"
	}
	if i.Format == FormatIntrusionLogs {
		return "intrusion.import.json"
	}
	if i.Format == FormatBugreport {
		return "bugreport.import.json"
	}
	if i.Format == FormatIOSBackup {
		return "ios.import.json"
	}
	if i.Format == FormatIOSFilesystem {
		return "ios-filesystem.import.json"
	}
	return "androidqf.import.json"
}

type sourceFile struct {
	name string
	info fs.FileInfo
}

// ValidRelativePath excludes ambiguous cross-platform paths and all control characters.
func ValidRelativePath(name string) bool {
	if !fs.ValidPath(name) || !utf8.ValidString(name) || len(name) > 240 || len(strings.Split(name, "/")) > 32 || strings.ContainsAny(name, "\\:") {
		return false
	}
	for _, char := range name {
		if char < 32 || char == 127 {
			return false
		}
	}
	for _, part := range strings.Split(name, "/") {
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return false
		}
	}
	return name != "."
}

const legacyImportLimit = 128 << 20
const legacyImportFileLimit = 4096
const AndroidQFFolderLimit = vault.MaxAndroidQFZIPSize
const AndroidQFInventoryBytes = 8 << 20
const IOSBackupFileLimit = 24576
const IOSBackupInventoryBytes = 24 << 20

func savedInputFileLimit(format string) int {
	if format == FormatIOSBackup || format == FormatIOSFilesystem {
		return IOSBackupFileLimit
	}
	return legacyImportFileLimit
}

type StorageShortfall struct {
	RequiredBytes, AvailableBytes uint64
}

func (s *StorageShortfall) Error() string {
	return fmt.Sprintf("capture requires %d MiB of free case storage and %d MiB are available",
		(s.RequiredBytes+(1<<20)-1)>>20, s.AvailableBytes>>20)
}

func inventory(root *os.Root, maxBytes int64, expanded bool, fileLimit int) ([]sourceFile, error) {
	files := []sourceFile{}
	total := int64(0)
	nodes := 0
	names := map[string]bool{}
	err := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		nodes++
		if nodes > 8192 {
			return errors.New("input tree exceeds node limit")
		}
		if name == "." {
			return nil
		}
		if !ValidRelativePath(name) || names[strings.ToLower(name)] {
			return errors.New("unsafe or ambiguous input path")
		}
		names[strings.ToLower(name)] = true
		if entry.Type()&fs.ModeSymlink != 0 {
			return errors.New("input symlinks are forbidden")
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() || info.Size() > 32<<20 && !expanded || len(files) >= fileLimit {
			return errors.New("input contains special or oversized files; no files omitted")
		}
		if info.Size() < 0 || info.Size() > maxBytes-total {
			return fmt.Errorf("input exceeds %d MiB; no sampling or selective import", maxBytes>>20)
		}
		total += info.Size()
		files = append(files, sourceFile{name, info})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("input contains no regular files")
	}
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
	return files, nil
}

func IsAPKFile(name string) bool { return strings.HasSuffix(strings.ToLower(name), ".apk") }

// readSource confines reads to the already-open root and checks file identity/size before and after.
func readSource(root *os.Root, file sourceFile) ([]byte, error) {
	stream, err := openSource(root, file.name)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	info, err := stream.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(file.info, info) || !info.Mode().IsRegular() || info.Size() != file.info.Size() || !info.ModTime().Equal(file.info.ModTime()) {
		return nil, errors.New("source identity changed")
	}
	data, err := io.ReadAll(io.LimitReader(stream, (32<<20)+1))
	if err != nil {
		return nil, err
	}
	end, err := stream.Stat()
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != file.info.Size() || !os.SameFile(info, end) || !end.ModTime().Equal(info.ModTime()) || end.Size() != info.Size() {
		return nil, errors.New("source changed while reading")
	}
	return data, nil
}

// CaptureAndroidQF preserves every input file and constructs an anonymous sealed tar from those exact bytes.
func CaptureAndroidQF(ctx context.Context, directory string, v *vault.Vault) (Import, *process.EvidenceArchive, error) {
	return captureSavedInput(ctx, directory, v, legacyImportLimit, true, false, "")
}

// CaptureExpandedAndroidQF keeps larger captures in individually authenticated
// artifacts, including the exact original container for ZIP sources.
func CaptureExpandedAndroidQF(ctx context.Context, source string, v *vault.Vault) (Import, *process.EvidenceArchive, error) {
	return captureSavedInput(ctx, source, v, AndroidQFFolderLimit, true, true, FormatAndroidQF)
}

// CaptureSamsungBackup preserves files individually. Samsung file scanners
// do not require a plaintext archive of the entire folder.
func CaptureSamsungBackup(ctx context.Context, directory string, v *vault.Vault) (Import, *process.EvidenceArchive, error) {
	return captureSavedInput(ctx, directory, v, AndroidQFFolderLimit, false, true, FormatSamsungBackup)
}

// CaptureIOSBackup preserves the complete modern logical backup in the case.
func CaptureIOSBackup(ctx context.Context, source string, v *vault.Vault) (Import, *process.EvidenceArchive, error) {
	return captureSavedInput(ctx, source, v, vault.MaxBackupSize, true, true, FormatIOSBackup)
}

func captureSavedInput(ctx context.Context, directory string, v *vault.Vault, limit int64, snapshot, expanded bool, format string) (Import, *process.EvidenceArchive, error) {
	imported := Import{Format: format}
	info, err := os.Stat(directory)
	if err != nil {
		return imported, nil, err
	}
	if !info.IsDir() {
		return captureZIP(ctx, directory, v, expanded, snapshot, format)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return imported, nil, err
	}
	defer root.Close()
	files, err := inventory(root, limit, expanded, savedInputFileLimit(format))
	if err != nil {
		return imported, nil, err
	}
	var bytes int64
	var chunks int64
	hasLargeFile := false
	for i, file := range files {
		bytes += file.info.Size()
		if file.info.Size() > 32<<20 {
			hasLargeFile = true
			chunks += (file.info.Size() + vault.BackupChunkSize - 1) / vault.BackupChunkSize
		}
		imported.Files = append(imported.Files, ImportedFile{Path: file.name, Artifact: fmt.Sprintf("qf.%04d.bin", i), Size: file.info.Size(), Mode: file.info.Mode().String(), Modified: file.info.ModTime().UTC().Format("2006-01-02T15:04:05.999999999Z07:00"), Status: "NOT_IMPORTED"})
	}
	if expanded {
		if err := checkSavedInputStorage(v, format, len(files), bytes, chunks); err != nil {
			return imported, nil, err
		}
	}
	capture := func(tarWriter *tar.Writer) error {
		written := int64(0)
		NotifyAndroidQFProgress(ctx, "SAVING_ANDROIDQF", written, bytes)
		for i, file := range files {
			if err := ctx.Err(); err != nil {
				return err
			}
			if file.info.Size() > 32<<20 {
				if err := captureLargeSavedChunks(v, &imported.Files[i], func(visit func([]byte) error) error {
					return visitLargeSavedSource(ctx, root, file, func(data []byte) error {
						if err := visit(data); err != nil {
							return err
						}
						written += int64(len(data))
						NotifyAndroidQFProgress(ctx, "SAVING_ANDROIDQF", written, bytes)
						return nil
					})
				}); err != nil {
					return err
				}
				imported.TotalBytes += file.info.Size()
				continue
			}
			data, err := readSource(root, file)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			artifact := fmt.Sprintf("qf.%04d.bin", i)
			if err = v.Put(artifact, data); err != nil {
				return err
			}
			imported.Files[i].SHA256 = hex.EncodeToString(sum[:])
			imported.Files[i].Status = "PRESERVED"
			imported.TotalBytes += int64(len(data))
			written += int64(len(data))
			NotifyAndroidQFProgress(ctx, "SAVING_ANDROIDQF", written, bytes)
			if tarWriter == nil {
				continue
			}
			if err = tarWriter.WriteHeader(imported.Files[i].tarHeader(true)); err != nil {
				return err
			}
			if _, err = tarWriter.Write(data); err != nil {
				return err
			}
		}
		return nil
	}
	var archive *process.EvidenceArchive
	if !snapshot || bytes > legacyImportLimit || hasLargeFile || len(files) > legacyImportFileLimit {
		err = capture(nil)
	} else {
		archive, err = process.NewEvidenceArchive(ctx, func(writer io.Writer) error {
			tarWriter := tar.NewWriter(writer)
			if err := capture(tarWriter); err != nil {
				return err
			}
			return tarWriter.Close()
		})
	}
	if err != nil {
		return imported, nil, err
	}
	good := false
	defer func() {
		if !good && archive != nil {
			archive.Close()
		}
	}()
	after, err := inventory(root, limit, expanded, savedInputFileLimit(format))
	if err != nil {
		return imported, nil, err
	}
	if len(after) != len(files) {
		return imported, nil, errors.New("source inventory changed during import")
	}
	var verified int64
	NotifyAndroidQFProgress(ctx, "VERIFYING_ANDROIDQF", verified, bytes)
	for i, file := range after {
		if err = ctx.Err(); err != nil {
			return imported, nil, err
		}
		if file.name != files[i].name || !os.SameFile(file.info, files[i].info) || !file.info.ModTime().Equal(files[i].info.ModTime()) {
			return imported, nil, errors.New("source inventory changed during import")
		}
		if file.info.Size() > 32<<20 {
			digest := sha256.New()
			if err := visitLargeSavedSource(ctx, root, file, func(data []byte) error {
				_, err := digest.Write(data)
				verified += int64(len(data))
				NotifyAndroidQFProgress(ctx, "VERIFYING_ANDROIDQF", verified, bytes)
				return err
			}); err != nil {
				return imported, nil, err
			}
			if hex.EncodeToString(digest.Sum(nil)) != imported.Files[i].SHA256 {
				return imported, nil, errors.New("source bytes changed during import")
			}
			continue
		}
		data, e := readSource(root, file)
		if e != nil {
			return imported, nil, e
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != imported.Files[i].SHA256 {
			return imported, nil, errors.New("source bytes changed during import")
		}
		verified += int64(len(data))
		NotifyAndroidQFProgress(ctx, "VERIFYING_ANDROIDQF", verified, bytes)
	}
	if archive != nil {
		imported.ArchiveSHA256 = archive.SHA256()
	}
	identity := sha256.New()
	for _, file := range imported.Files {
		fmt.Fprintf(identity, "%s\x00%d\x00%s\n", file.Path, file.Size, file.SHA256)
	}
	imported.SourceSHA256 = hex.EncodeToString(identity.Sum(nil))
	if err = verifySourceHashes(&imported, v); err != nil {
		return imported, nil, err
	}
	imported.Complete = true
	good = true
	return imported, archive, nil
}

func checkSavedInputStorage(v *vault.Vault, format string, files int, bytes, chunks int64) error {
	// Leave room for the inventory, scanner evidence, derived DEX and report.
	perFile := 9
	if format == FormatIOSBackup || format == FormatIOSFilesystem {
		// Each file may need its own result from all three scanners.
		// The retained source also accounts for each encrypted file or receipt.
		perFile = 4
	}
	entries := int64(len(v.Entries)+perFile*files+16384) + chunks
	if entries > vault.MaxCaseEntries {
		return errors.New("capture and analysis would exceed the signed case inventory")
	}
	available, err := storage.AvailableBytes(v.Root)
	if err != nil {
		return fmt.Errorf("cannot verify storage for this capture: %w", err)
	}
	minimum := uint64(bytes) + uint64(entries)*4096 + (256 << 20)
	if available < minimum {
		return &StorageShortfall{RequiredBytes: minimum, AvailableBytes: available}
	}
	return nil
}
