package acquisition

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

// SnapshotImported recreates the complete analysis view from authenticated encrypted case artifacts.
func SnapshotImported(ctx context.Context, imported *Import, v *vault.Vault) (*process.EvidenceArchive, error) {
	if imported.Format != "" && imported.Format != FormatAndroidQF && imported.Format != FormatIOSBackup && imported.Format != FormatIOSFilesystem && imported.Format != FormatBugreport && imported.Format != FormatIntrusionLogs && imported.Format != FormatSamsungBackup {
		return nil, errors.New("unknown saved import format")
	}
	if !imported.Complete || len(imported.Files) == 0 || len(imported.Files) > savedInputFileLimit(imported.Format) {
		return nil, errors.New("incomplete imported source cannot be replayed")
	}
	total := int64(0)
	var limit int64 = legacyImportLimit
	expanded := imported.Format == FormatSamsungBackup || imported.Format == FormatAndroidQF || imported.Format == FormatIOSBackup || imported.Format == FormatIOSFilesystem && imported.IOSZIPProjection == nil
	if expanded {
		limit = AndroidQFFolderLimit
	}
	if imported.Format == FormatIOSBackup || imported.Format == FormatIOSFilesystem && imported.IOSZIPProjection == nil {
		limit = vault.MaxBackupSize
	}
	seen := map[string]bool{}
	artifacts := map[string]bool{}
	hasLargeFile := false
	for _, file := range imported.Files {
		largeFile := expanded &&
			file.Size > 32<<20 && len(file.Chunks) > 0 && len(file.ReceiptSHA256) == 64
		if !ValidRelativePath(file.Path) || seen[strings.ToLower(file.Path)] || file.Status != "PRESERVED" || file.Size < 0 || len(file.SHA256) != 64 ||
			file.Size > 32<<20 && !largeFile || !largeFile && (len(file.Chunks) != 0 || file.ReceiptSHA256 != "") {
			return nil, errors.New("invalid imported evidence inventory")
		}
		if file.Artifact == "" || artifacts[file.Artifact] {
			return nil, errors.New("duplicate or absent imported evidence reference")
		}
		artifacts[file.Artifact] = true
		for _, name := range file.Chunks {
			if name == "" || artifacts[name] {
				return nil, errors.New("duplicate or absent imported file chunk reference")
			}
			artifacts[name] = true
		}
		hasLargeFile = hasLargeFile || largeFile
		seen[strings.ToLower(file.Path)] = true
		if file.Size > limit-total {
			return nil, errors.New("imported evidence exceeds replay profile")
		}
		total += file.Size
	}
	if total != imported.TotalBytes {
		return nil, errors.New("imported byte accounting mismatch")
	}
	if imported.IOSZIPProjection != nil {
		if imported.Format != FormatIOSFilesystem {
			return nil, errors.New("large ZIP projection is only valid for an iOS filesystem")
		}
		if err := verifyIOSZIPProjection(ctx, imported, v); err != nil {
			return nil, err
		}
	} else if imported.Container != nil {
		container := imported.Container
		if !container.Complete || len(container.Chunks) == 0 {
			return nil, errors.New("incomplete original ZIP container")
		}
		maximum := int64(vault.MaxImportedZIPSize)
		if expanded {
			maximum = AndroidQFFolderLimit
		}
		if container.Size <= 0 || container.Size > maximum || len(container.SHA256) != 64 || imported.SourceSHA256 != container.SHA256 ||
			int64(len(container.Chunks)) != (container.Size+vault.ImportedZIPChunkSize-1)/vault.ImportedZIPChunkSize {
			return nil, errors.New("original ZIP container digest mismatch")
		}
		if err := verifyContainerFiles(ctx, imported, v); err != nil {
			return nil, err
		}
	} else {
		hash := sha256.New()
		for _, file := range imported.Files {
			fmt.Fprintf(hash, "%s\x00%d\x00%s\n", file.Path, file.Size, file.SHA256)
		}
		if hex.EncodeToString(hash.Sum(nil)) != imported.SourceSHA256 {
			return nil, errors.New("original source inventory identity mismatch")
		}
	}
	verifyFiles := func(stream *tar.Writer) error {
		for _, file := range imported.Files {
			if err := ctx.Err(); err != nil {
				return err
			}
			if len(file.Chunks) > 0 {
				if err := verifyLargeSavedFile(ctx, file, v); err != nil {
					return err
				}
				continue
			}
			data, err := v.Read(file.Artifact)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			if int64(len(data)) != file.Size || hex.EncodeToString(sum[:]) != file.SHA256 {
				return errors.New("imported file plaintext digest mismatch")
			}
			if stream == nil {
				continue
			}
			if err = stream.WriteHeader(file.tarHeader(imported.Format == "" || imported.Format == FormatAndroidQF)); err != nil {
				return err
			}
			if _, err = stream.Write(data); err != nil {
				return err
			}
		}
		return nil
	}
	if imported.Format == FormatSamsungBackup || expanded && (total > legacyImportLimit || hasLargeFile || len(imported.Files) > legacyImportFileLimit) {
		if err := verifyFiles(nil); err != nil {
			return nil, err
		}
		return nil, verifySourceHashes(imported, v)
	}
	archive, err := process.NewEvidenceArchive(ctx, func(writer io.Writer) error {
		stream := tar.NewWriter(writer)
		if err := verifyFiles(stream); err != nil {
			return err
		}
		return stream.Close()
	})
	if err != nil {
		return nil, err
	}
	if err = verifySourceHashes(imported, v); err != nil {
		archive.Close()
		return nil, err
	}
	imported.ArchiveSHA256 = archive.SHA256()
	return archive, nil
}
