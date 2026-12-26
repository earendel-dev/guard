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
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

const maxIOSZIPEntries = 131072
const currentIOSZIPScope = 3

// IOSZIPScope records the reviewed projection of a large original ZIP. The
// original container and analytical members retain separate byte accounting.
type IOSZIPScope struct {
	Schema  int             `json:"schema"`
	Entries int             `json:"entries"`
	Skipped []IOSZIPSkipped `json:"skipped,omitempty"`
}

type IOSZIPSkipped struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

func CaptureIOSFilesystem(ctx context.Context, source string, v *vault.Vault) (Import, *process.EvidenceArchive, error) {
	info, err := os.Lstat(source)
	if err != nil {
		return Import{}, nil, err
	}
	if info.IsDir() || info.Mode().IsRegular() && strings.EqualFold(filepath.Ext(source), ".zip") &&
		(info.Size() <= vault.MaxImportedZIPSize || supportsFullIOSZIP(source, info)) {
		return captureSavedInput(ctx, source, v, vault.MaxBackupSize, true, true, FormatIOSFilesystem)
	}
	if !info.Mode().IsRegular() || !strings.EqualFold(filepath.Ext(source), ".zip") {
		return Import{}, nil, errors.New("select a saved filesystem directory or ZIP")
	}
	backup, err := CaptureBackup(ctx, source, vault.IOSFilesystemZIP, v)
	container := &Container{SHA256: backup.SHA256, Size: backup.Size, Chunks: backup.Chunks, Complete: backup.Complete}
	imported := Import{Format: FormatIOSFilesystem, Container: container, SourceSHA256: container.SHA256,
		SourceIntegrity: "NOT_AVAILABLE", IOSZIPProjection: &IOSZIPScope{Schema: currentIOSZIPScope}}
	if err != nil {
		return imported, nil, err
	}
	reader := NewSealedChunkReader(ctx, v, container.Chunks, container.Size)
	defer reader.Close()
	members, count, skipped, err := iosZIPMembers(ctx, reader, container.Size, imported.IOSZIPProjection.Schema)
	imported.IOSZIPProjection.Entries, imported.IOSZIPProjection.Skipped = count, skipped
	if err != nil {
		return imported, nil, err
	}
	for i, member := range members {
		entry := member.file
		imported.Files = append(imported.Files, ImportedFile{Path: member.path, ArchivePath: entry.Name, Artifact: fmt.Sprintf("qf.%04d.bin", i),
			Size: int64(entry.UncompressedSize64), Mode: entry.Mode().String(),
			Modified: entry.Modified.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"), Status: "NOT_IMPORTED"})
	}
	archive, err := process.NewEvidenceArchive(ctx, func(output io.Writer) error {
		stream := tar.NewWriter(output)
		for i, member := range members {
			if err := ctx.Err(); err != nil {
				return err
			}
			data, err := readIOSZIPMember(member.file)
			if err != nil {
				return err
			}
			file := &imported.Files[i]
			if err := v.Put(file.Artifact, data); err != nil {
				return err
			}
			file.SHA256, file.Status = fmt.Sprintf("%x", sha256.Sum256(data)), "PRESERVED"
			imported.TotalBytes += int64(len(data))
			if err := stream.WriteHeader(&tar.Header{Name: file.Path, Size: file.Size, Mode: 0600, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
				return err
			}
			if _, err := stream.Write(data); err != nil {
				return err
			}
		}
		return stream.Close()
	})
	if err != nil {
		return imported, nil, err
	}
	imported.ArchiveSHA256, imported.Complete = archive.SHA256(), true
	return imported, archive, nil
}

// Choose the historical projection for large archives with entries that
// cannot safely form a complete read-only tree. Capture verifies the chosen
// input independently before either profile reaches the analyst.
func supportsFullIOSZIP(source string, expected os.FileInfo) bool {
	parent, err := os.OpenRoot(filepath.Dir(source))
	if err != nil {
		return false
	}
	defer parent.Close()
	file, err := openSource(parent, filepath.Base(source))
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !sameFolderNode(expected, info) {
		return false
	}
	_, err = readZIPMembersForFormat(file, info.Size(), true, FormatIOSFilesystem)
	return err == nil
}

type iosZIPMember struct {
	path   string
	group  string
	file   *zip.File
	offset int64
}

var iosZIPDatabases = []string{
	"private/var/mobile/Library/Safari/History.db",
	"private/var/mobile/Library/Safari/BrowserState.db",
	"private/var/mobile/Library/Image Cache/Favicons/Favicons.db",
	"private/var/wireless/Library/Databases/DataUsage.sqlite",
	"private/var/networkd/netusage.sqlite",
	"private/var/networkd/db/netusage.sqlite",
}

var iosZIPAdditionalDatabases = []string{
	"private/var/mobile/Library/SMS/sms.db",
	"private/var/mobile/Library/TCC/TCC.db",
}

var iosZIPAdditionalFiles = []string{
	"private/var/mobile/Library/Preferences/com.apple.identityservices.idstatuscache.plist",
	"private/var/mobile/Library/IdentityServices/idstatuscache.plist",
	"private/var/mobile/Library/Preferences/.GlobalPreferences.plist",
	"private/var/db/diagnostics/shutdown.log",
}

var iosZIPBrowserDatabases = []string{
	"private/var/mobile/Containers/Data/Application/*/Library/Application Support/Google/Chrome/Default/History",
	"private/var/mobile/Containers/Data/Application/*/Library/Application Support/Google/Chrome/Default/Favicons",
	"private/var/mobile/profile.profile/browser.db",
}

// Reviewed mobile exporters can prefix archived paths with a single slash or
// place all paths under one wrapping directory. Only fixed, relative worker
// names are emitted. No general extraction of the ZIP takes place.
func iosZIPPath(name string, schema int) (root, normalized, base string) {
	name = strings.TrimPrefix(strings.TrimSuffix(name, "/"), "/")
	if !ValidRelativePath(name) {
		return "", "", ""
	}
	parts := strings.SplitN(name, "/", 2)
	var candidates = []struct{ root, relative string }{{".", name}}
	if len(parts) == 2 {
		candidates = append(candidates, struct{ root, relative string }{parts[0], parts[1]})
	}
	for _, candidate := range candidates {
		if schema >= 2 {
			for _, file := range iosZIPAdditionalFiles {
				if strings.EqualFold(candidate.relative, file) {
					return candidate.root, candidate.relative, file
				}
			}
			if base := iosZIPDatabaseBase(candidate.relative, iosZIPAdditionalDatabases); base != "" {
				return candidate.root, candidate.relative, base
			}
		}
		if base := iosZIPDatabaseBase(candidate.relative, iosZIPDatabases); base != "" {
			return candidate.root, candidate.relative, base
		}
		if schema >= 3 {
			for _, suffix := range []string{"-wal", "-shm", "-journal", ""} {
				base, present := strings.CutSuffix(candidate.relative, suffix)
				if !present {
					continue
				}
				for _, pattern := range iosZIPBrowserDatabases {
					if matched, _ := path.Match(pattern, base); matched {
						return candidate.root, candidate.relative, base
					}
				}
			}
		}
	}
	return "", "", ""
}

func iosZIPDatabaseBase(name string, databases []string) string {
	for _, database := range databases {
		for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
			if strings.EqualFold(name, database+suffix) {
				return database
			}
		}
	}
	return ""
}

func iosZIPMembers(ctx context.Context, input io.ReaderAt, size int64, schema int) ([]iosZIPMember, int, []IOSZIPSkipped, error) {
	if schema < 1 || schema > currentIOSZIPScope {
		return nil, 0, nil, errors.New("unsupported iOS ZIP scope version")
	}
	count, central, err := boundedIOSZIPDirectory(input, size)
	if err != nil {
		return nil, 0, nil, err
	}
	archive, err := zip.NewReader(input, size)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return nil, count, nil, err
	}
	if archive == nil || len(archive.File) != count {
		return nil, count, nil, errors.New("iOS ZIP entry count disagrees with the verified directory")
	}
	root := ""
	byName := map[string]iosZIPMember{}
	foldedNames := map[string]bool{}
	oversized := map[string]bool{}
	var dataRegions []iosZIPMember
	bases := map[string]bool{}
	for _, file := range archive.File {
		if err := ctx.Err(); err != nil {
			return nil, count, nil, err
		}
		entryRoot, name, base := iosZIPPath(file.Name, schema)
		if name == "" {
			continue
		}
		suffix, exact := strings.CutPrefix(name, base)
		folded := strings.ToLower(name)
		if !exact || suffix != strings.ToLower(suffix) || (root != "" && root != entryRoot) || byName[name].file != nil ||
			schema >= 3 && foldedNames[folded] || !file.Mode().IsRegular() || file.NonUTF8 ||
			file.Flags&1 != 0 || file.Method != zip.Store && file.Method != zip.Deflate {
			return nil, count, nil, errors.New("a reviewed iOS ZIP path is ambiguous, encrypted or unsupported")
		}
		root = entryRoot
		foldedNames[folded] = true
		bases[base] = true
		if file.UncompressedSize64 > 32<<20 || file.CompressedSize64 > 32<<20 {
			if schema == 1 {
				return nil, count, nil, errors.New("a reviewed iOS ZIP path is too large")
			}
			oversized[base] = true
			byName[name] = iosZIPMember{path: name, group: base, file: file}
			continue
		}
		start, err := file.DataOffset()
		if err != nil || start < 30 || start > central || file.CompressedSize64 > uint64(central-start) {
			return nil, count, nil, errors.New("reviewed iOS ZIP member extends beyond the local data region")
		}
		member := iosZIPMember{path: name, group: base, file: file, offset: start}
		byName[name] = member
		dataRegions = append(dataRegions, member)
	}
	sort.Slice(dataRegions, func(i, j int) bool { return dataRegions[i].offset < dataRegions[j].offset })
	for i := 1; i < len(dataRegions); i++ {
		previous, next := dataRegions[i-1], dataRegions[i]
		if next.offset == previous.offset || next.offset < previous.offset+int64(previous.file.CompressedSize64) {
			return nil, count, nil, errors.New("reviewed iOS ZIP members have overlapping data ranges")
		}
	}
	groups := map[string][]iosZIPMember{}
	for _, member := range byName {
		if _, exists := byName[member.group]; exists {
			groups[member.group] = append(groups[member.group], member)
		}
	}
	priority := slices.Concat(iosZIPDatabases, iosZIPAdditionalDatabases, iosZIPAdditionalFiles)
	if schema >= 3 {
		for _, fixed := range priority {
			delete(bases, fixed)
		}
		var browserPaths []string
		for base := range bases {
			browserPaths = append(browserPaths, base)
		}
		sort.Strings(browserPaths)
		priority = append(priority, browserPaths...)
	}
	var members []iosZIPMember
	var skipped []IOSZIPSkipped
	var bytes uint64
	for _, base := range priority {
		if oversized[base] {
			skipped = append(skipped, IOSZIPSkipped{base, "MEMBER_EXCEEDS_LIMIT"})
			continue
		}
		var groupBytes uint64
		for _, member := range groups[base] {
			groupBytes += member.file.UncompressedSize64
		}
		if bytes+groupBytes > legacyImportLimit || schema >= 3 && len(members)+len(groups[base]) > legacyImportFileLimit {
			if schema == 1 {
				return nil, count, nil, errors.New("reviewed iOS databases exceed the sealed analysis profile")
			}
			skipped = append(skipped, IOSZIPSkipped{base, "ANALYSIS_BUDGET"})
			continue
		}
		bytes += groupBytes
		members = append(members, groups[base]...)
	}
	if len(members) == 0 {
		return nil, count, skipped, errors.New("no supported iOS files are within the reviewed analysis scope")
	}
	sort.Slice(members, func(i, j int) bool { return members[i].path < members[j].path })
	return members, count, skipped, nil
}

func readIOSZIPMember(file *zip.File) ([]byte, error) {
	stream, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	data, err := io.ReadAll(io.LimitReader(stream, int64(file.UncompressedSize64)+1))
	if err != nil || uint64(len(data)) != file.UncompressedSize64 {
		return nil, errors.Join(err, errors.New("iOS ZIP member failed size or CRC verification"))
	}
	return data, nil
}

func verifyIOSZIPProjection(ctx context.Context, imported *Import, v *vault.Vault) error {
	c, scope := imported.Container, imported.IOSZIPProjection
	if c == nil || !c.Complete || c.Size <= vault.MaxImportedZIPSize || c.Size > vault.MaxBackupSize ||
		int64(len(c.Chunks)) != (c.Size+vault.BackupChunkSize-1)/vault.BackupChunkSize ||
		len(c.SHA256) != 64 || imported.SourceSHA256 != c.SHA256 || scope.Schema < 1 || scope.Schema > currentIOSZIPScope {
		return errors.New("invalid large iOS ZIP case inventory")
	}
	reader := NewSealedChunkReader(ctx, v, c.Chunks, c.Size)
	defer reader.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, io.NewSectionReader(reader, 0, c.Size)); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != c.SHA256 {
		return errors.New("preserved large iOS ZIP digest mismatch")
	}
	members, count, skipped, err := iosZIPMembers(ctx, reader, c.Size, scope.Schema)
	if err != nil || count != scope.Entries || !slices.Equal(skipped, scope.Skipped) || len(members) != len(imported.Files) {
		return errors.Join(err, errors.New("preserved iOS ZIP and reviewed inventory disagree"))
	}
	for i, member := range members {
		file := imported.Files[i]
		data, err := readIOSZIPMember(member.file)
		if err != nil || member.path != file.Path || member.file.Name != file.ArchivePath || int64(len(data)) != file.Size || fmt.Sprintf("%x", sha256.Sum256(data)) != file.SHA256 {
			return errors.Join(err, errors.New("preserved iOS ZIP member does not match the reviewed inventory"))
		}
	}
	return nil
}

// Bound even the actual directory record count before archive/zip allocates
// from untrusted metadata. Neither segments nor prefixed archives are needed.
func boundedIOSZIPDirectory(input io.ReaderAt, size int64) (count int, central int64, err error) {
	if size > vault.MaxBackupSize {
		return 0, 0, errors.New("invalid iOS ZIP original size")
	}
	return boundedZIPDirectory(input, size, maxIOSZIPEntries)
}

func boundedZIPDirectory(input io.ReaderAt, size int64, maxEntries uint64) (count int, central int64, err error) {
	if size < 22 {
		return 0, 0, errors.New("invalid ZIP original size")
	}
	tail := make([]byte, min(size, 65557))
	base := size - int64(len(tail))
	if _, err := input.ReadAt(tail, base); err != nil {
		return 0, 0, err
	}
	u := binary.LittleEndian
	for i := len(tail) - 22; i >= 0; i-- {
		h := tail[i:]
		if u.Uint32(h) != 0x06054b50 || 22+int(u.Uint16(h[20:])) != len(h) {
			continue
		}
		end := uint64(base + int64(i))
		entries, bytes, offset := uint64(u.Uint16(h[10:])), uint64(u.Uint32(h[12:])), uint64(u.Uint32(h[16:]))
		if u.Uint16(h[4:]) != 0 || u.Uint16(h[6:]) != 0 || u.Uint16(h[8:]) != u.Uint16(h[10:]) {
			break
		}
		classicEnd := offset <= end && bytes == end-offset
		if !classicEnd || entries == 0xffff || bytes == 0xffffffff || offset == 0xffffffff {
			if end < 76 {
				break
			}
			var records [76]byte
			if _, err := input.ReadAt(records[:], int64(end)-76); err != nil {
				return 0, 0, err
			}
			r, locator := records[:56], records[56:]
			if u.Uint32(r) != 0x06064b50 || u.Uint64(r[4:]) != 44 || u.Uint32(r[16:]) != 0 || u.Uint32(r[20:]) != 0 ||
				u.Uint64(r[24:]) != u.Uint64(r[32:]) || u.Uint32(locator) != 0x07064b50 || u.Uint32(locator[4:]) != 0 ||
				u.Uint64(locator[8:]) != end-76 || u.Uint32(locator[16:]) != 1 {
				break
			}
			wideEntries, wideBytes, wideOffset := u.Uint64(r[32:]), u.Uint64(r[40:]), u.Uint64(r[48:])
			if (entries != 0xffff && entries != wideEntries) || (bytes != 0xffffffff && bytes != wideBytes) ||
				(offset != 0xffffffff && offset != wideOffset) {
				break
			}
			entries, bytes, offset, end = wideEntries, wideBytes, wideOffset, end-76
		}
		if entries == 0 || entries > maxEntries || bytes > 32<<20 || offset > end || bytes != end-offset {
			break
		}
		directory := make([]byte, bytes)
		if _, err := input.ReadAt(directory, int64(offset)); err != nil {
			return 0, 0, err
		}
		for len(directory) != 0 {
			if count == int(entries) || len(directory) < 46 || u.Uint32(directory) != 0x02014b50 || u.Uint16(directory[34:]) != 0 {
				return 0, 0, errors.New("invalid ZIP central record")
			}
			span := 46 + int(u.Uint16(directory[28:])) + int(u.Uint16(directory[30:])) + int(u.Uint16(directory[32:]))
			if span > len(directory) {
				return 0, 0, errors.New("truncated ZIP central record")
			}
			count++
			directory = directory[span:]
		}
		if count == int(entries) {
			return count, int64(offset), nil
		}
		break
	}
	return 0, 0, errors.New("unsupported, inconsistent or oversized ZIP directory")
}
