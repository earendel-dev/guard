//go:build linux

package guard

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const eventMask = unix.IN_MODIFY | unix.IN_ATTRIB | unix.IN_CLOSE_WRITE | unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_CREATE | unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_UNMOUNT

type watchBinding struct {
	path, component, child string
	directory              bool
}
type inotifyBackend struct {
	fd       int
	bindings map[int][]watchBinding
	paths    map[string]bool
}

func newEventBackend() (eventBackend, error) {
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		return nil, err
	}
	return &inotifyBackend{fd: fd, bindings: map[int][]watchBinding{}, paths: map[string]bool{}}, nil
}

func (b *inotifyBackend) Add(path string) error {
	if b.paths[path] {
		return nil
	}
	if len(b.paths) >= 128 || filepath.Clean(path) != path {
		return errors.New("invalid event path or count")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("event target is not a regular file")
	}
	add := func(binding watchBinding) error {
		if len(b.bindings) >= 1024 {
			return errors.New("event watch budget exceeded")
		}
		mask := uint32(eventMask | unix.IN_DONT_FOLLOW | unix.IN_MASK_ADD)
		if binding.directory {
			mask |= unix.IN_ONLYDIR
		}
		wd, err := unix.InotifyAddWatch(b.fd, binding.path, mask)
		if err != nil {
			return err
		}
		for _, old := range b.bindings[wd] {
			if old == binding {
				return nil
			}
		}
		b.bindings[wd] = append(b.bindings[wd], binding)
		return nil
	}
	if err = add(watchBinding{path: path, component: path}); err != nil {
		return err
	}
	child := filepath.Base(path)
	for directory, depth := filepath.Dir(path), 0; ; depth++ {
		if depth >= 64 {
			return errors.New("event ancestor budget exceeded")
		}
		if err = add(watchBinding{path: directory, component: path, child: child, directory: true}); err != nil {
			return err
		}
		if directory == "/" {
			break
		}
		child, directory = filepath.Base(directory), filepath.Dir(directory)
	}
	b.paths[path] = true
	return nil
}

func (b *inotifyBackend) Wait() error {
	poll := []unix.PollFd{{Fd: int32(b.fd), Events: unix.POLLIN}}
	_, err := unix.Poll(poll, 100)
	if errors.Is(err, unix.EINTR) {
		return nil
	}
	if err != nil {
		return err
	}
	if poll[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
		return errors.New("event descriptor unavailable")
	}
	return nil
}

func (b *inotifyBackend) Drain() (*fileEvent, uint64, error) {
	buffer := make([]byte, 64<<10)
	var count uint64
	for reads := 0; reads < 16; reads++ {
		n, err := unix.Read(b.fd, buffer)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) {
			return nil, count, nil
		}
		if err != nil || n == 0 {
			return nil, count, errors.New("event read failed")
		}
		count++
		event, err := b.decode(buffer[:n])
		if event != nil || err != nil {
			return event, count, err
		}
	}
	return &fileEvent{Kind: "EVENT_DRAIN_BUDGET_EXCEEDED", Detail: "Unrelated directory activity exceeded the bounded notification-drain budget; selected-file coverage is uncertain"}, count, nil
}

func (b *inotifyBackend) decode(data []byte) (*fileEvent, error) {
	for len(data) > 0 {
		if len(data) < unix.SizeofInotifyEvent {
			return nil, errors.New("short event header")
		}
		wd := int(int32(binary.NativeEndian.Uint32(data)))
		mask := binary.NativeEndian.Uint32(data[4:])
		nameLength := binary.NativeEndian.Uint32(data[12:])
		if nameLength > unix.NAME_MAX+1+16 || uint64(nameLength) > uint64(len(data)-unix.SizeofInotifyEvent) {
			return nil, errors.New("invalid event name length")
		}
		length := int(nameLength)
		nameBytes := data[unix.SizeofInotifyEvent : unix.SizeofInotifyEvent+length]
		if length > 0 {
			end := bytes.IndexByte(nameBytes, 0)
			if end < 0 {
				return nil, errors.New("unterminated event name")
			}
			nameBytes = nameBytes[:end]
		}
		name := string(nameBytes)
		if strings.ContainsAny(name, "/\x00") {
			return nil, errors.New("invalid event name")
		}
		data = data[unix.SizeofInotifyEvent+length:]
		if mask&unix.IN_Q_OVERFLOW != 0 {
			return &fileEvent{Kind: "EVENT_QUEUE_OVERFLOW", Detail: "Kernel file notification queue overflowed; selected-file coverage is uncertain"}, nil
		}
		bindings, ok := b.bindings[wd]
		if !ok {
			return nil, errors.New("unknown event watch")
		}
		for _, binding := range bindings {
			self := mask&(unix.IN_IGNORED|unix.IN_UNMOUNT|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF) != 0
			if binding.directory && !self && name != binding.child && !(name == "" && mask&unix.IN_ATTRIB != 0) {
				continue
			}
			if mask&(eventMask|unix.IN_IGNORED) == 0 {
				continue
			}
			kind := "FILE_MUTATION_EVENT"
			if self {
				kind = "FILE_WATCH_LOST"
			}
			return &fileEvent{Kind: kind, Path: binding.component, Detail: fmt.Sprintf("Linux inotify mask=0x%x on selected component or ancestor; event observation does not attribute an actor or prove content/execution", mask)}, nil
		}
	}
	return nil, nil
}

func (b *inotifyBackend) Counts() (int, int) { return len(b.paths), len(b.bindings) }
func (b *inotifyBackend) Close() error       { return unix.Close(b.fd) }
