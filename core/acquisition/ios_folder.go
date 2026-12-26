package acquisition

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/earendel-dev/guard/core/vault"
)

const maxIOSFolderNodes = 131072

// CaptureIOSBackupFolder preserves a complete tree as an encrypted stream of
// portable TAR bytes. It treats every member as opaque saved evidence.
func CaptureIOSBackupFolder(ctx context.Context, source string, v *vault.Vault) (vault.Backup, int, int64, error) {
	var result vault.Backup
	if err := ctx.Err(); err != nil {
		return result, 0, 0, err
	}
	initial, err := os.Lstat(source)
	if err != nil {
		return result, 0, 0, err
	}
	if !initial.IsDir() {
		return result, 0, 0, errors.New("select an ordinary iOS backup directory")
	}
	root, err := os.OpenRoot(source)
	if err != nil {
		return result, 0, 0, err
	}
	defer root.Close()
	members, total, err := iosFolderInventory(ctx, root, initial)
	if err != nil {
		return result, 0, 0, err
	}
	var archiveSize archiveByteCount
	var fileCount int
	for _, member := range members {
		if err = ctx.Err(); err != nil {
			return result, 0, 0, err
		}
		if err = tar.NewWriter(&archiveSize).WriteHeader(iosFolderHeader(member)); err != nil {
			return result, 0, 0, err
		}
		if !member.info.IsDir() {
			archiveSize += archiveByteCount((member.info.Size() + 511) / 512 * 512)
			fileCount++
		}
	}
	archiveSize += 1024 // End-of-archive records.
	if fileCount == 0 || int64(archiveSize) > vault.MaxBackupSize {
		return result, 0, 0, errors.New("iOS folder must contain regular files and fit in the signed case inventory")
	}
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := writeIOSFolder(ctx, writer, root, members)
		writer.CloseWithError(err)
		done <- err
	}()
	result, err = v.PutBackup(ctx, reader, int64(archiveSize), vault.IOSBackupFolder)
	reader.Close()
	if writeErr := <-done; err != nil || writeErr != nil {
		return result, 0, 0, errors.Join(err, writeErr)
	}

	// Independently re-read all members. The same canonical stream must result.
	digest := sha256.New()
	if err = writeIOSFolder(ctx, digest, root, members); err != nil {
		return result, 0, 0, err
	}
	if result.SHA256 != hex.EncodeToString(digest.Sum(nil)) {
		return result, 0, 0, errors.New("iOS backup folder bytes changed during preservation")
	}
	after, _, err := iosFolderInventory(ctx, root, initial)
	if err != nil {
		return result, 0, 0, err
	}
	if len(members) != len(after) {
		return result, 0, 0, errors.New("iOS backup folder inventory changed")
	}
	for i, member := range members {
		if member.name != after[i].name || !sameFolderNode(member.info, after[i].info) {
			return result, 0, 0, errors.New("iOS backup folder inventory changed")
		}
	}
	selected, err := os.Lstat(source)
	if err != nil {
		return result, 0, 0, err
	}
	if !sameFolderNode(initial, selected) {
		return result, 0, 0, errors.New("selected iOS backup folder changed")
	}
	if err = ctx.Err(); err != nil {
		return result, 0, 0, err
	}
	result.Complete = true
	return result, fileCount, total, nil
}

type archiveByteCount int64

func (n *archiveByteCount) Write(p []byte) (int, error) {
	*n += archiveByteCount(len(p))
	return len(p), nil
}

func sameFolderNode(initial, current fs.FileInfo) bool {
	return os.SameFile(initial, current) && initial.Mode() == current.Mode() &&
		initial.Size() == current.Size() && initial.ModTime().Equal(current.ModTime())
}

func iosFolderInventory(ctx context.Context, root *os.Root, initial fs.FileInfo) ([]sourceFile, int64, error) {
	var members []sourceFile
	var total int64
	names := map[string]bool{}
	var walk func(string, fs.FileInfo) error
	walk = func(name string, expected fs.FileInfo) error {
		dir, err := openSource(root, name)
		if err != nil {
			return err
		}
		defer dir.Close()
		info, err := dir.Stat()
		if err != nil {
			return err
		}
		if !sameFolderNode(expected, info) {
			return errors.New("iOS backup subdirectory changed")
		}
		for {
			if err = ctx.Err(); err != nil {
				return err
			}
			children, err := dir.ReadDir(128)
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			for _, child := range children {
				relative := path.Join(name, child.Name())
				folded := strings.ToLower(relative)
				if len(members) == maxIOSFolderNodes || !ValidRelativePath(relative) || names[folded] {
					return errors.New("iOS backup folder exceeds the node limit or includes an unsafe or ambiguous path")
				}
				node, err := root.Lstat(relative)
				if err != nil {
					return err
				}
				switch {
				case node.IsDir():
				case node.Mode().IsRegular() && node.Size() >= 0 && node.Size() <= vault.MaxBackupSize-total:
					total += node.Size()
				default:
					return errors.New("iOS backup folder contains a link, special file or oversized input")
				}
				names[folded] = true
				members = append(members, sourceFile{name: relative, info: node})
				if node.IsDir() {
					if err = walk(relative, node); err != nil {
						return err
					}
				}
			}
		}
	}
	if err := walk(".", initial); err != nil {
		return nil, 0, err
	}
	sort.Slice(members, func(i, j int) bool { return members[i].name < members[j].name })
	return members, total, nil
}

func iosFolderHeader(member sourceFile) *tar.Header {
	h := &tar.Header{
		Name: member.name, Typeflag: tar.TypeReg, Mode: 0600,
		Size: member.info.Size(), ModTime: member.info.ModTime().UTC(), Format: tar.FormatPAX,
	}
	if member.info.IsDir() {
		h.Name += "/"
		h.Typeflag, h.Size, h.Mode = tar.TypeDir, 0, 0700
	}
	return h
}

func writeIOSFolder(ctx context.Context, dest io.Writer, root *os.Root, members []sourceFile) error {
	w := tar.NewWriter(dest)
	for _, member := range members {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := w.WriteHeader(iosFolderHeader(member)); err != nil {
			return err
		}
		if !member.info.IsDir() {
			if err := copyIOSFolderFile(ctx, w, root, member); err != nil {
				return err
			}
		}
	}
	return w.Close()
}

func copyIOSFolderFile(ctx context.Context, w io.Writer, root *os.Root, member sourceFile) error {
	f, err := openSource(root, member.name)
	if err != nil {
		return err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return err
	}
	if !sameFolderNode(member.info, before) {
		return errors.New("iOS backup file identity changed")
	}
	if _, err = io.CopyN(w, folderFileReader{ctx, f}, before.Size()); err != nil {
		return err
	}
	after, err := f.Stat()
	if err != nil {
		return err
	}
	if !sameFolderNode(before, after) {
		return errors.New("iOS backup file changed during preservation")
	}
	return nil
}

type folderFileReader struct {
	ctx context.Context
	io.Reader
}

func (r folderFileReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}
