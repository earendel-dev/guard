//go:build linux && amd64

package process

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
	"golang.org/x/sys/unix"
)

const apkViewName = "original.apk"

// A single regular file is the entire filesystem. The sandbox receives only
// that file, and every cache miss is served from the authenticated case reader.
type apkViewRoot struct {
	fs.Inode
	file *apkViewNode
}

func (root *apkViewRoot) OnAdd(ctx context.Context) {
	root.AddChild(apkViewName, root.NewPersistentInode(ctx, root.file, fs.StableAttr{Mode: unix.S_IFREG}), false)
}

type apkViewNode struct {
	fs.Inode
	ctx       context.Context
	size      int64
	mu        sync.Mutex
	source    io.ReaderAt
	readError error
}

func (n *apkViewNode) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	out.Mode = unix.S_IFREG | 0400
	out.Size = uint64(n.size)
	out.Uid = uint32(os.Geteuid())
	out.Gid = uint32(os.Getegid())
	return 0
}

func (n *apkViewNode) Open(_ context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	if flags&unix.O_ACCMODE != unix.O_RDONLY {
		return nil, 0, unix.EROFS
	}
	return nil, fuse.FOPEN_KEEP_CACHE, 0
}

func (n *apkViewNode) Read(_ context.Context, _ fs.FileHandle, dst []byte, offset int64) (fuse.ReadResult, syscall.Errno) {
	got, err := n.ReadAt(dst, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, unix.EIO
	}
	return fuse.ReadResultData(dst[:got]), 0
}

func (n *apkViewNode) ReadAt(dst []byte, offset int64) (int, error) {
	if offset < 0 || offset >= n.size {
		return 0, io.EOF
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.source == nil {
		return 0, io.ErrClosedPipe
	}
	if n.readError != nil {
		return 0, n.readError
	}
	if err := n.ctx.Err(); err != nil {
		return 0, err
	}
	size := min(len(dst), int(n.size-offset))
	got, err := n.source.ReadAt(dst[:size], offset)
	if err != nil || got != size {
		n.readError = errors.New("authenticated evidence view could not read its complete original bytes")
		return 0, n.readError
	}
	if size != len(dst) {
		return got, io.EOF
	}
	return got, nil
}

func (n *apkViewNode) result() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.readError
}

func verifyFuseHelper() error {
	// Go-FUSE invokes the system helper as the ordinary Guard account. Require
	// the OS-owned executable before calling it and rule out PATH interposition.
	helper, err := exec.LookPath("fusermount3")
	if err != nil || helper != "/usr/bin/fusermount3" && helper != "/bin/fusermount3" {
		return ErrWholeAPKView
	}
	helper, err = filepath.EvalSymlinks(helper)
	var info unix.Stat_t
	if err != nil || helper != "/usr/bin/fusermount3" || unix.Stat(helper, &info) != nil ||
		info.Uid != 0 || info.Mode&unix.S_IFMT != unix.S_IFREG || info.Mode&0022 != 0 {
		return ErrWholeAPKView
	}
	return nil
}

func mountAPKFile(ctx context.Context, size int64, reader io.ReaderAt, release func()) (*apkFileView, error) {
	if err := verifyFuseHelper(); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "guard-apk-view-")
	if err != nil {
		return nil, errors.Join(ErrWholeAPKView, err)
	}
	node := &apkViewNode{ctx: ctx, size: size, source: reader}
	server, err := fs.Mount(dir, &apkViewRoot{file: node}, &fs.Options{
		MountOptions: fuse.MountOptions{FsName: "guard-apk", SyncRead: true,
			Options: []string{"ro", "nodev", "nosuid", "noexec", "default_permissions"}},
	})
	if err != nil {
		os.Remove(dir)
		return nil, errors.Join(ErrWholeAPKView, err)
	}
	return &apkFileView{path: filepath.Join(dir, apkViewName), reader: node, err: node.result,
		close: sync.OnceValue(func() error {
			node.mu.Lock()
			node.source = nil
			release()
			node.mu.Unlock()
			if err := server.Unmount(); err != nil {
				return err
			}
			return os.Remove(dir)
		})}, nil
}

type evidenceDirectory struct {
	fs.Inode
	dirs  map[string]*evidenceDirectory
	files map[string]*apkViewNode
}

func (d *evidenceDirectory) OnAdd(ctx context.Context) {
	for name, sub := range d.dirs {
		d.AddChild(name, d.NewPersistentInode(ctx, sub, fs.StableAttr{Mode: unix.S_IFDIR}), false)
	}
	for name, file := range d.files {
		d.AddChild(name, d.NewPersistentInode(ctx, file, fs.StableAttr{Mode: unix.S_IFREG}), false)
	}
}

type treeReader func([]byte, int64) (int, error)

func (read treeReader) ReadAt(data []byte, offset int64) (int, error) {
	return read(data, offset)
}

func mountEvidenceTree(ctx context.Context, files []EvidenceTreeFile, read func(int, []byte, int64) (int, error), release func()) (*apkFileView, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := verifyFuseHelper(); err != nil {
		return nil, errors.New("read-only saved file view unavailable")
	}
	root := &evidenceDirectory{}
	nodes := make([]*apkViewNode, len(files))
	for i, file := range files {
		at, name := root, file.Path
		for {
			component, rest, found := strings.Cut(name, "/")
			if !found {
				if at.dirs[component] != nil || at.files[component] != nil {
					return nil, errors.New("saved file name collides with another tree entry")
				}
				if at.files == nil {
					at.files = map[string]*apkViewNode{}
				}
				node := &apkViewNode{ctx: ctx, size: file.Size, source: treeReader(func(dst []byte, offset int64) (int, error) {
					return read(i, dst, offset)
				})}
				at.files[component], nodes[i] = node, node
				break
			}
			if at.files[component] != nil {
				return nil, errors.New("saved directory name collides with a file")
			}
			if at.dirs == nil {
				at.dirs = map[string]*evidenceDirectory{}
			}
			if at.dirs[component] == nil {
				at.dirs[component] = &evidenceDirectory{}
			}
			at, name = at.dirs[component], rest
		}
	}
	dir, err := os.MkdirTemp("", "guard-saved-view-")
	if err != nil {
		return nil, err
	}
	server, err := fs.Mount(dir, root, &fs.Options{
		MountOptions: fuse.MountOptions{FsName: "guard-saved", SyncRead: true,
			Options: []string{"ro", "nodev", "nosuid", "noexec", "default_permissions"}},
	})
	if err != nil {
		os.Remove(dir)
		return nil, err
	}
	return &apkFileView{path: dir, err: func() error {
		for _, node := range nodes {
			if err := node.result(); err != nil {
				return err
			}
		}
		return nil
	}, close: sync.OnceValue(func() error {
		for _, node := range nodes {
			node.mu.Lock()
			node.source = nil
			node.mu.Unlock()
		}
		release()
		if err := server.Unmount(); err != nil {
			return err
		}
		return os.Remove(dir)
	})}, nil
}
