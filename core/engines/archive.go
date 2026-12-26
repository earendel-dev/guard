package engines

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/process"
)

// ArchiveCoverage records declared ZIP constraints independently of the scanner's
// exit code. Some ClamAV member-size skips are reported as OK by the CLI.
type ArchiveCoverage struct {
	MemberScan             *MemberScan                 `json:"member_scan,omitempty"`
	Members                *acquisition.APKMemberCheck `json:"apk_member_check,omitempty"`
	Method                 string                      `json:"method"`
	Status                 string                      `json:"status"`
	Reason                 string                      `json:"reason,omitempty"`
	Entries                int                         `json:"entries"`
	LimitedMembers         int                         `json:"limited_members"`
	ExpansionLimitExceeded bool                        `json:"expansion_limit_exceeded"`
	Issues                 []ArchiveIssue              `json:"issues"`
	OmittedIssues          int                         `json:"omitted_issues"`
}

type ArchiveIssue struct {
	Index      int    `json:"index"`
	Name       string `json:"name,omitempty"`
	NameSHA256 string `json:"name_sha256"`
	Reason     string `json:"reason"`
}

func zipCoverage(data []byte) *ArchiveCoverage {
	return zipCoverageForScan(data, false)
}

func zipCoverageForScan(data []byte, largeAPK bool) *ArchiveCoverage {
	size := int64(len(data))
	fileBytes, scanBytes, _ := process.ClamAVProfile(size, largeAPK)
	return zipCoverageReader(bytes.NewReader(data), size, fileBytes, scanBytes, largeAPK)
}

func zipCoverageReader(source io.ReaderAt, size, fileBytes, scanBytes int64, checkDirectory bool) *ArchiveCoverage {
	var magic [4]byte
	if _, err := source.ReadAt(magic[:], 0); err != nil ||
		magic != [4]byte{'P', 'K', 3, 4} && magic != [4]byte{'P', 'K', 5, 6} && magic != [4]byte{'P', 'K', 7, 8} {
		return nil
	}
	result := &ArchiveCoverage{Method: "ZIP_DECLARED_METADATA_V1", Status: "COMPLETED", Issues: []ArchiveIssue{}}
	if checkDirectory && acquisition.CheckAPKZIPDirectory(source, size) != nil {
		result.Status, result.Reason = "PARTIAL", "ZIP structure could not be independently inventoried"
		return result
	}
	reader, err := zip.NewReader(source, size)
	if err != nil {
		result.Status, result.Reason = "PARTIAL", "ZIP structure could not be independently inventoried"
		return result
	}
	result.Entries = len(reader.File)
	memberLimit := process.ClamAVArchiveMemberLimit(checkDirectory)
	if len(reader.File) > memberLimit {
		result.Status, result.Reason = "PARTIAL", fmt.Sprintf("Declared archive membership exceeds ClamAV's %d-member setting", memberLimit)
		return result
	}
	remaining := uint64(max(0, scanBytes-size))
	seen := map[string]bool{}
	for index, file := range reader.File {
		reason := ""
		if file.UncompressedSize64 > remaining {
			result.ExpansionLimitExceeded = true
			remaining = 0
			reason = fmt.Sprintf("Original and declared expanded members exceed the %d-byte scan allowance", scanBytes)
		} else {
			remaining -= file.UncompressedSize64
		}
		switch {
		case seen[file.Name]:
			reason = "Duplicate member name makes content identity ambiguous"
		case file.UncompressedSize64 > uint64(fileBytes):
			reason = fmt.Sprintf("Declared member size exceeds %d bytes", fileBytes)
		case file.Flags&1 != 0:
			reason = "Encrypted member is outside reviewed plaintext coverage"
		case file.Method != zip.Store && file.Method != zip.Deflate:
			reason = "Compression method is outside reviewed ZIP coverage"
		case !file.Mode().IsRegular() && !(file.FileInfo().IsDir() && file.UncompressedSize64 == 0):
			reason = "Nonregular archive member is outside reviewed coverage"
		}
		seen[file.Name] = true
		if reason == "" {
			continue
		}
		result.LimitedMembers++
		result.Status = "PARTIAL"
		if len(result.Issues) < 64 {
			digest := sha256.Sum256([]byte(file.Name))
			name := ""
			if len(file.Name) <= 240 && utf8.ValidString(file.Name) {
				name = file.Name
			}
			result.Issues = append(result.Issues, ArchiveIssue{Index: index, Name: name, NameSHA256: hex.EncodeToString(digest[:]), Reason: reason})
		} else {
			result.OmittedIssues++
		}
	}
	if result.Status == "PARTIAL" {
		result.Reason = "Declared ZIP content exceeds one or more reviewed scanner coverage bounds"
	}
	return result
}

// The original file and all matches stay untouched. This bounded fallback
// describes ZIP structure only, even when every listed entry passes.
func supplementClamAVTimeout(ctx context.Context, row *ArtifactScan, input io.ReaderAt, size int64, knownAPK bool) {
	if !row.BytecodeTimeout || row.Status != "PARTIAL" || row.ArchiveCoverage == nil || ctx.Err() != nil ||
		!knownAPK && !strings.HasSuffix(strings.ToLower(row.Artifact), ".apk") {
		return
	}
	check := acquisition.VerifyAPKMembers(ctx, input, size)
	row.ArchiveCoverage.Members = &check
}
