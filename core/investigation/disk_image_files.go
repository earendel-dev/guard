package investigation

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

type diskRegionCoverage struct {
	Region             string `json:"region"`
	Status             string `json:"status"`
	Files              int    `json:"files"`
	Skipped            int    `json:"skipped"`
	Special            int    `json:"special"`
	Volumes            int    `json:"volumes,omitempty"`
	OpenedVolumes      int    `json:"opened_volumes,omitempty"`
	LockedVolumes      int    `json:"locked_volumes,omitempty"`
	UnavailableVolumes int    `json:"unavailable_volumes,omitempty"`
}

type diskFileCoverage struct {
	SourceSHA256  string               `json:"source_sha256"`
	RuntimeSHA256 string               `json:"runtime_sha256"`
	ImageLayout   string               `json:"image_layout"`
	ExpandedSize  int64                `json:"expanded_size,omitempty"`
	Regions       []diskRegionCoverage `json:"regions"`
}

func scanDiskImageFiles(ctx context.Context, c Config, v *vault.Vault, r *model.Report, log *audit.Log, backup vault.Backup) error {
	check := model.Check{ID: "disk-image-files", Tool: "The Sleuth Kit / libfsapfs", Status: "NOT_AVAILABLE", ReasonCode: "DISK_FILES_READER_UNAVAILABLE",
		Reason: "The reviewed filesystem reader is unavailable. The exact image and any separate byte scan remain available."}
	record := func() error {
		r.Checks = append(r.Checks, check)
		return log.Append("analysis", check.ID, check.Status)
	}
	if c.DiskImageRuntime == nil || c.PythonSandbox == nil || !backup.Complete || backup.Size == 0 {
		return record()
	}
	if err := checkpointOfflineIntegrity(ctx); err != nil {
		return err
	}
	raw, err := v.ReadVerified(diskImageInventoryArtifact)
	var inventory acquisition.DiskImageInventory
	if err != nil || json.Unmarshal(raw, &inventory) != nil ||
		inventory.SourceSHA256 != backup.SHA256 || inventory.SourceSize != backup.Size {
		check.Status, check.ReasonCode, check.Reason = "BLOCKED", "DISK_FILES_UNREADABLE", "No authenticated partition inventory was available."
		return record()
	}
	contents := acquisition.NewSealedChunkReader(ctx, v.ReadOnlySnapshot(), backup.Chunks, backup.Size)
	defer contents.Close()
	var reader io.ReaderAt = contents
	logicalSize := backup.Size
	coverage := diskFileCoverage{SourceSHA256: backup.SHA256, RuntimeSHA256: c.DiskImageRuntime.SHA256, ImageLayout: inventory.Layout}
	if inventory.Layout == "ANDROID_SPARSE_SIGNATURE" {
		expanded, err := acquisition.OpenAndroidSparseImage(ctx, contents, backup.Size)
		if err != nil {
			check.Status, check.ReasonCode, check.Reason = "BLOCKED", "DISK_FILES_UNREADABLE", "The Android sparse image could not be verified and expanded."
			return record()
		}
		reader, logicalSize = expanded, expanded.Size
		coverage.ExpandedSize = logicalSize
		inventory, err = acquisition.ProbeDiskImage(reader, logicalSize)
		if err != nil {
			check.Status, check.ReasonCode, check.Reason = "BLOCKED", "DISK_FILES_UNREADABLE", "The expanded Android image could not be inspected."
			return record()
		}
	}
	partitions := inventory.Partitions
	if inventory.Layout == "FILESYSTEM_SIGNATURE" {
		partitions = []acquisition.DiskPartition{{Index: 0, Size: logicalSize, Signature: inventory.Signature}}
	}
	if len(partitions) == 0 {
		check.Status, check.ReasonCode, check.Reason = "NOT_SUPPORTED", "DISK_FILES_UNREADABLE", "No supported filesystem or partition ranges were found."
		return record()
	}
	files := make([]process.EvidenceTreeFile, len(partitions))
	regions := make([]process.ImageRegion, len(partitions))
	var total int64
	for i, part := range partitions {
		if part.Offset < 0 || part.Size <= 0 || part.Size > logicalSize-part.Offset || part.Size > logicalSize-total {
			return errors.New("invalid authenticated partition bounds")
		}
		name := fmt.Sprintf("region-%04d", part.Index)
		files[i], regions[i] = process.EvidenceTreeFile{Path: name, Size: part.Size}, process.ImageRegion{Name: name, Signature: part.Signature}
		total += part.Size
	}
	var mu sync.Mutex
	view, err := process.NewEvidenceTree(ctx, files, total, backup.SHA256, func(index int, data []byte, offset int64) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		part := partitions[index]
		return io.NewSectionReader(reader, part.Offset, part.Size).ReadAt(data, offset)
	}, func() {})
	if err != nil {
		check.Status, check.ReasonCode, check.Reason = "BLOCKED", "DISK_FILES_UNREADABLE", "The verified read-only view of the image could not be established."
		return record()
	}
	defer view.Close()
	if err := log.Append("analysis", check.ID, "STARTED"); err != nil {
		return err
	}
	imported := acquisition.Import{Format: acquisition.FormatDiskImageFiles, SourceSHA256: backup.SHA256, SourceIntegrity: "NOT_AVAILABLE"}
	maxFiles := min(24576, (vault.MaxCaseEntries-len(v.Entries)-2048)/6)
	if maxFiles < 1 {
		check.Status, check.ReasonCode, check.Reason = "BLOCKED", "DISK_FILES_UNREADABLE", "The case has insufficient room for file-level results."
		return record()
	}
	err = process.ExtractDiskFiles(ctx, *c.PythonSandbox, c.Python, c.PythonSHA256, *c.DiskImageRuntime, view, regions, maxFiles, func(stream io.Reader) error {
		return preserveDiskImageFiles(ctx, v, stream, regions, maxFiles, &imported, &coverage)
	})
	if err == nil {
		check.Status, check.ReasonCode = "PARTIAL", "DISK_FILES_READY"
		opened := 0
		for _, region := range coverage.Regions {
			if region.Status == "READABLE" || region.Status == "FILE_BUDGET" && region.Files > 0 {
				opened++
			}
		}
		check.Reason = fmt.Sprintf("%d file(s) extracted from %d readable region(s). The file checks and the region list show what was checked.", len(imported.Files), opened)
		if opened == 0 {
			check.Status, check.ReasonCode, check.Reason = "NOT_SUPPORTED", "DISK_FILES_UNREADABLE", "The reader did not open any filesystem regions. See the region list for coverage."
		} else {
			check.DiskImageFiles = &model.DiskImageFileCoverage{Files: len(imported.Files), ReadableRegions: opened, Regions: len(partitions)}
		}
	} else {
		check.Status, check.ReasonCode, check.Reason = "PARTIAL", "DISK_FILES_INTERRUPTED", "Reading the filesystem stopped before it finished. Any fully extracted files and the exact original are retained."
	}
	imported.Complete = err == nil
	for name, value := range map[string]any{imported.InventoryArtifact(): imported, "disk-image.files-coverage.json": coverage} {
		data, err := json.Marshal(value)
		if err != nil {
			return err
		}
		if err := v.Put(name, data); err != nil {
			return err
		}
		if name == "disk-image.files-coverage.json" {
			check.Artifact, check.ArtifactSHA256 = name, fmt.Sprintf("%x", sha256.Sum256(data))
		}
	}
	if err := record(); err != nil || len(imported.Files) == 0 || ctx.Err() != nil {
		return err
	}
	// The worker can stop at a damaged entry. Every previously emitted file
	// with complete framing is still a valid checked input in its own right.
	imported.Complete = true
	if err := analyzeImportedNative(ctx, c, r, v, log, imported); err != nil {
		return err
	}
	return analyzeDiskIOSFiles(ctx, c, v, r, log, imported)
}

// Give MVT a logical filesystem only when a single extracted region has
// the same layout as an existing iOS filesystem import. The image inventory
// remains the source of the unmodified paths and original image digest.
func analyzeDiskIOSFiles(ctx context.Context, c Config, v *vault.Vault, r *model.Report, log *audit.Log, extracted acquisition.Import) error {
	var prefix string
	for _, file := range extracted.Files {
		parts := strings.SplitN(file.Path, "/", 5)
		for n := 1; n <= 2 && n+2 < len(parts); n++ {
			if parts[n] != "private" || parts[n+1] != "var" {
				continue
			}
			root := strings.Join(parts[:n], "/") + "/"
			if prefix != "" && root != prefix {
				r.Checks = append(r.Checks, model.Check{ID: "mvt", Tool: "mvt", Status: "NOT_RUN",
					ReasonCode: "DISK_MVT_AMBIGUOUS", Reason: "More than one image region has an Apple filesystem layout. Guard retained the individual files and their scanner results."})
				return log.Append("analysis", "mvt", "NOT_RUN")
			}
			prefix = root
			break
		}
	}
	if prefix == "" {
		return nil
	}
	projected := acquisition.Import{Format: acquisition.FormatIOSFilesystem, Complete: true, SourceIntegrity: "NOT_AVAILABLE"}
	for _, file := range extracted.Files {
		relative, found := strings.CutPrefix(file.Path, prefix)
		if !found {
			continue
		}
		file.ArchivePath, file.Path = file.Path, relative
		projected.Files = append(projected.Files, file)
		projected.TotalBytes += file.Size
	}
	slices.SortFunc(projected.Files, func(a, b acquisition.ImportedFile) int { return strings.Compare(a.Path, b.Path) })
	digest := sha256.New()
	for _, file := range projected.Files {
		fmt.Fprintf(digest, "%s\x00%d\x00%s\n", file.Path, file.Size, file.SHA256)
	}
	projected.SourceSHA256 = fmt.Sprintf("%x", digest.Sum(nil))
	raw, err := json.Marshal(projected)
	if err != nil {
		return err
	}
	if err := v.Put(projected.InventoryArtifact(), raw); err != nil {
		return err
	}
	r.Limitations = append(r.Limitations, "MVT receives readable members from the single supported filesystem tree inside the preserved image. The image extraction inventory records original paths and coverage.")
	return analyzeImportedMVT(ctx, c, r, v, log, projected, nil, nil)
}

func preserveDiskImageFiles(ctx context.Context, v *vault.Vault, stream io.Reader, regions []process.ImageRegion, maxFiles int, result *acquisition.Import, coverage *diskFileCoverage) error {
	reader := tar.NewReader(stream)
	seen := make(map[string]bool)
	counts := make(map[string]int, len(regions))
	for _, region := range regions {
		counts[region.Name] = 0
	}
	for {
		member, err := reader.Next()
		if err != nil {
			return err
		}
		if member.Typeflag != tar.TypeReg || !acquisition.ValidRelativePath(member.Name) || seen[strings.ToLower(member.Name)] {
			return errors.New("invalid filesystem member")
		}
		if member.Name == "coverage.json" {
			if member.Size < 0 || member.Size > 1<<20 {
				return errors.New("invalid filesystem coverage size")
			}
			data, err := io.ReadAll(reader)
			var report struct {
				Regions []diskRegionCoverage `json:"regions"`
			}
			if err != nil || json.Unmarshal(data, &report) != nil || len(report.Regions) != len(regions) {
				return errors.New("invalid filesystem coverage record")
			}
			for i, row := range report.Regions {
				if row.Region != regions[i].Name || row.Files != counts[row.Region] || row.Skipped < 0 || row.Special < 0 ||
					row.Volumes < 0 || row.OpenedVolumes < 0 || row.LockedVolumes < 0 || row.UnavailableVolumes < 0 ||
					row.OpenedVolumes > row.Volumes || row.LockedVolumes > row.Volumes-row.OpenedVolumes ||
					row.UnavailableVolumes > row.Volumes-row.OpenedVolumes-row.LockedVolumes {
					return errors.New("filesystem coverage disagrees with extraction")
				}
				switch row.Status {
				case "READABLE", "FILE_BUDGET", "UNSUPPORTED", "UNREADABLE", "ENCRYPTED":
				default:
					return errors.New("unknown filesystem extraction status")
				}
			}
			if _, err := reader.Next(); err != io.EOF {
				return errors.New("unexpected data after filesystem coverage record")
			}
			coverage.Regions = report.Regions
			return nil
		}
		region, _, _ := strings.Cut(member.Name, "/")
		if _, ok := counts[region]; !ok || region == member.Name || len(result.Files) >= maxFiles ||
			member.Size < 0 || member.Size > vault.MaxBackupSize-result.TotalBytes {
			return errors.New("extracted file falls outside the admitted image regions or case capacity")
		}
		item, err := acquisition.PreserveExtractedMember(ctx, v, member.Name, fmt.Sprintf("disk-file.%05d.bin", len(result.Files)), member.Size, reader)
		if err != nil {
			return err
		}
		seen[strings.ToLower(member.Name)] = true
		result.TotalBytes += item.Size
		result.Files = append(result.Files, item)
		counts[region]++
	}
}
