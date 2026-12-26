package acquisition

import (
	"archive/tar"
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

// Container records the exact original ZIP as ordered encrypted chunks, including ZIP metadata.
type Container struct {
	SHA256   string   `json:"sha256"`
	Size     int64    `json:"size"`
	Chunks   []string `json:"chunks"`
	Complete bool     `json:"complete"`
}

// checkZIPDirectory bounds allocation before the standard ZIP parser sees untrusted entries.
func checkZIPDirectory(archive io.ReaderAt, length int64) error {
	tailSize := int64(65557)
	if length < tailSize {
		tailSize = length
	}
	if tailSize < 22 {
		return errors.New("truncated ZIP directory")
	}
	tail := make([]byte, int(tailSize))
	if _, err := archive.ReadAt(tail, length-tailSize); err != nil {
		return err
	}
	for i := len(tail) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:i+4]) != 0x06054b50 || i+22+int(binary.LittleEndian.Uint16(tail[i+20:i+22])) != len(tail) {
			continue
		}
		disk := binary.LittleEndian.Uint16(tail[i+4 : i+6])
		startDisk := binary.LittleEndian.Uint16(tail[i+6 : i+8])
		entries := binary.LittleEndian.Uint16(tail[i+10 : i+12])
		diskEntries := binary.LittleEndian.Uint16(tail[i+8 : i+10])
		size := binary.LittleEndian.Uint32(tail[i+12 : i+16])
		offset := binary.LittleEndian.Uint32(tail[i+16 : i+20])
		endOffset := uint64(length - tailSize + int64(i))
		if disk != 0 || startDisk != 0 || diskEntries != entries || entries == 0 || entries > 8192 || size > 4<<20 || uint64(offset)+uint64(size) != endOffset {
			return errors.New("unsupported or oversized ZIP central directory; ZIP64/multidisk/prefixed archives not accepted")
		}
		central := make([]byte, int(size))
		if _, err := archive.ReadAt(central, int64(offset)); err != nil {
			return err
		}
		position, count := 0, 0
		for position < len(central) {
			if len(central)-position < 46 || binary.LittleEndian.Uint32(central[position:position+4]) != 0x02014b50 {
				return errors.New("invalid ZIP central record")
			}
			span := 46 + int(binary.LittleEndian.Uint16(central[position+28:position+30])) + int(binary.LittleEndian.Uint16(central[position+30:position+32])) + int(binary.LittleEndian.Uint16(central[position+32:position+34]))
			if span > len(central)-position {
				return errors.New("truncated ZIP central record")
			}
			count++
			if count > int(entries) {
				return errors.New("ZIP entry count contradicts end record")
			}
			position += span
		}
		if count != int(entries) {
			return errors.New("ZIP entry count contradicts central directory")
		}
		return nil
	}
	return errors.New("ZIP end directory missing; encrypted age captures require separate decryption")
}

func captureZIP(ctx context.Context, path string, v *vault.Vault, expandedProfile, makeSnapshot bool, format string) (Import, *process.EvidenceArchive, error) {
	imported := Import{Format: format, Container: &Container{Chunks: []string{}}}
	if !strings.EqualFold(filepath.Ext(path), ".zip") {
		return imported, nil, errors.New("select a saved directory or plaintext ZIP; encrypted age captures require separate owner-controlled decryption")
	}
	parent, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return imported, nil, err
	}
	defer parent.Close()
	file, err := openSource(parent, filepath.Base(path))
	if err != nil {
		return imported, nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return imported, nil, err
	}
	maximum := int64(vault.MaxImportedZIPSize)
	if expandedProfile {
		maximum = AndroidQFFolderLimit
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maximum {
		return imported, nil, errors.New("selected ZIP size exceeds its import profile or is empty")
	}
	container := imported.Container
	if expandedProfile {
		if err := checkSavedInputStorage(v, format, 0, info.Size(), (info.Size()+vault.ImportedZIPChunkSize-1)/vault.ImportedZIPChunkSize); err != nil {
			return imported, nil, err
		}
	}
	digest := sha256.New()
	NotifyAndroidQFProgress(ctx, "SAVING_ANDROIDQF_ZIP", 0, info.Size())
	if err := visitSizedChunks(ctx, file, info.Size(), vault.ImportedZIPChunkSize, func(data []byte) error {
		name := vault.ImportedZIPChunkName(len(container.Chunks))
		if err := v.Put(name, data); err != nil {
			return err
		}
		container.Chunks = append(container.Chunks, name)
		container.Size += int64(len(data))
		NotifyAndroidQFProgress(ctx, "SAVING_ANDROIDQF_ZIP", container.Size, info.Size())
		_, err := digest.Write(data)
		return err
	}); err != nil {
		return imported, nil, err
	}
	end, err := file.Stat()
	if err != nil {
		return imported, nil, err
	}
	if !os.SameFile(info, end) || info.Size() != end.Size() || !info.ModTime().Equal(end.ModTime()) || end.Size() != container.Size {
		return imported, nil, errors.New("ZIP source changed during capture")
	}
	if _, err = file.Seek(0, 0); err != nil {
		return imported, nil, err
	}
	hash := sha256.New()
	var verified int64
	NotifyAndroidQFProgress(ctx, "VERIFYING_ANDROIDQF", 0, info.Size())
	if err := visitSizedChunks(ctx, file, info.Size(), vault.ImportedZIPChunkSize, func(data []byte) error {
		_, err := hash.Write(data)
		verified += int64(len(data))
		NotifyAndroidQFProgress(ctx, "VERIFYING_ANDROIDQF", verified, info.Size())
		return err
	}); err != nil {
		return imported, nil, err
	}
	if hex.EncodeToString(hash.Sum(nil)) != hex.EncodeToString(digest.Sum(nil)) {
		return imported, nil, errors.New("ZIP source bytes changed")
	}
	selected, err := parent.Lstat(filepath.Base(path))
	if err != nil {
		return imported, nil, err
	}
	if !selected.Mode().IsRegular() || !os.SameFile(info, selected) || selected.Size() != info.Size() || !selected.ModTime().Equal(info.ModTime()) {
		return imported, nil, errors.New("ZIP source identity/size/time changed")
	}
	if err = ctx.Err(); err != nil {
		return imported, nil, err
	}
	container.SHA256 = hex.EncodeToString(digest.Sum(nil))
	container.Complete = true
	raw := newSealedChunkReader(ctx, v, container.Chunks, container.Size, vault.ImportedZIPChunkSize)
	defer raw.Close()
	files, err := readZIPMembersForFormat(raw, container.Size, expandedProfile, format)
	if err != nil {
		return imported, nil, err
	}
	hasLargeFile := false
	var expanded, memberChunks int64
	for i, entry := range files {
		file := ImportedFile{Path: entry.Name, Artifact: fmt.Sprintf("qf.%04d.bin", i), Size: int64(entry.UncompressedSize64), Mode: entry.Mode().String(), Modified: entry.Modified.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"), Status: "NOT_IMPORTED"}
		if AndroidQFLogPath(entry.Name) {
			file.ZIPLogTime = zipLogTime(entry)
		}
		imported.Files = append(imported.Files, file)
		expanded += file.Size
		if file.Size > 32<<20 {
			hasLargeFile = true
			memberChunks += (file.Size + vault.BackupChunkSize - 1) / vault.BackupChunkSize
		}
	}
	if expandedProfile {
		if err := checkSavedInputStorage(v, format, len(files), expanded, memberChunks); err != nil {
			return imported, nil, err
		}
	}
	capture := func(tarWriter *tar.Writer) error {
		written := int64(0)
		NotifyAndroidQFProgress(ctx, "SAVING_ANDROIDQF", written, expanded)
		for i, entry := range files {
			if err := ctx.Err(); err != nil {
				return err
			}
			stream, e := entry.Open()
			if e != nil {
				return e
			}
			if entry.UncompressedSize64 > 32<<20 {
				file := &imported.Files[i]
				err := captureLargeSavedChunks(v, file, func(visit func([]byte) error) error {
					return visitSizedChunks(ctx, stream, file.Size, vault.BackupChunkSize, func(data []byte) error {
						if err := visit(data); err != nil {
							return err
						}
						written += int64(len(data))
						NotifyAndroidQFProgress(ctx, "SAVING_ANDROIDQF", written, expanded)
						return nil
					})
				})
				if err := errors.Join(err, stream.Close()); err != nil {
					return err
				}
				imported.TotalBytes += file.Size
				continue
			}
			data, e := io.ReadAll(io.LimitReader(stream, (32<<20)+1))
			stream.Close()
			if e != nil {
				return e
			}
			if uint64(len(data)) != entry.UncompressedSize64 {
				return errors.New("ZIP expansion size mismatch")
			}
			if err := v.Put(imported.Files[i].Artifact, data); err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			imported.Files[i].SHA256 = hex.EncodeToString(sum[:])
			imported.Files[i].Status = "PRESERVED"
			imported.TotalBytes += int64(len(data))
			written += int64(len(data))
			NotifyAndroidQFProgress(ctx, "SAVING_ANDROIDQF", written, expanded)
			if tarWriter == nil {
				continue
			}
			if err := tarWriter.WriteHeader(imported.Files[i].tarHeader(true)); err != nil {
				return err
			}
			if _, err := tarWriter.Write(data); err != nil {
				return err
			}
		}
		return nil
	}
	var snapshot *process.EvidenceArchive
	if !makeSnapshot || hasLargeFile || expanded > legacyImportLimit || len(files) > legacyImportFileLimit {
		err = capture(nil)
	} else {
		snapshot, err = process.NewEvidenceArchive(ctx, func(writer io.Writer) error {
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
	if snapshot != nil {
		imported.ArchiveSHA256 = snapshot.SHA256()
	}
	imported.SourceSHA256 = container.SHA256
	if err = verifySourceHashes(&imported, v); err != nil {
		if snapshot != nil {
			snapshot.Close()
		}
		return imported, nil, err
	}
	imported.Complete = true
	return imported, snapshot, nil
}

func readZIPMembers(raw io.ReaderAt, size int64, expandedProfile bool) ([]*zip.File, error) {
	return readZIPMembersForFormat(raw, size, expandedProfile, "")
}

func readZIPMembersForFormat(raw io.ReaderAt, size int64, expandedProfile bool, format string) ([]*zip.File, error) {
	maxExpanded := uint64(legacyImportLimit)
	fileLimit := savedInputFileLimit(format)
	centralLimit := max(8192, 2*fileLimit)
	central := size
	if expandedProfile {
		maxExpanded = uint64(AndroidQFFolderLimit)
		if format == FormatIOSBackup || format == FormatIOSFilesystem {
			maxExpanded = uint64(vault.MaxBackupSize)
		}
		_, offset, err := boundedZIPDirectory(raw, size, uint64(centralLimit))
		if err != nil {
			return nil, err
		}
		central = offset
	} else {
		if err := checkZIPDirectory(raw, size); err != nil {
			return nil, err
		}
	}
	reader, err := zip.NewReader(raw, size)
	if err != nil {
		return nil, err
	}
	if len(reader.File) > centralLimit {
		return nil, errors.New("ZIP entry count exceeds profile")
	}
	files := []*zip.File{}
	type dataRange struct{ start, end int64 }
	var ranges []dataRange
	names := map[string]bool{}
	total := uint64(0)
	for _, entry := range reader.File {
		name := strings.TrimSuffix(entry.Name, "/")
		if !ValidRelativePath(name) || names[strings.ToLower(name)] {
			return nil, errors.New("unsafe or duplicate ZIP member")
		}
		names[strings.ToLower(name)] = true
		if entry.Mode().IsDir() {
			continue
		}
		if !entry.Mode().IsRegular() || entry.Flags&1 != 0 || entry.Method != zip.Store && entry.Method != zip.Deflate || len(files) >= fileLimit ||
			entry.UncompressedSize64 > 32<<20 && !expandedProfile {
			return nil, errors.New("unsupported, encrypted, linked or oversized ZIP entry")
		}
		start, err := entry.DataOffset()
		if err != nil || start < 30 || start > central || entry.CompressedSize64 > uint64(central-start) {
			return nil, errors.New("ZIP member extends beyond the available local data")
		}
		ranges = append(ranges, dataRange{start, start + int64(entry.CompressedSize64)})
		if entry.UncompressedSize64 > maxExpanded-total {
			return nil, errors.New("ZIP expansion exceeds complete-import budget")
		}
		total += entry.UncompressedSize64
		files = append(files, entry)
	}
	if len(files) == 0 {
		return nil, errors.New("ZIP contains no input files")
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })
	for i := 1; i < len(ranges); i++ {
		if ranges[i].start == ranges[i-1].start || ranges[i].start < ranges[i-1].end {
			return nil, errors.New("ZIP members have overlapping local data")
		}
	}
	fileNames := map[string]bool{}
	for _, entry := range files {
		fileNames[strings.ToLower(entry.Name)] = true
	}
	for _, entry := range files {
		parts := strings.Split(strings.ToLower(entry.Name), "/")
		for i := 1; i < len(parts); i++ {
			parentName := strings.Join(parts[:i], "/")
			if fileNames[parentName] {
				return nil, errors.New("ZIP file and directory names collide")
			}
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })

	return files, nil
}
