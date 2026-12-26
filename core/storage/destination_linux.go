//go:build linux

package storage

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func LiveRequired() (bool, error) {
	return liveRequired("/etc", liveRequested())
}

func liveRequired(etc string, requested bool) (bool, error) {
	found := false
	for _, marker := range []struct{ directory, content string }{
		{"guard", "GUARD_LIVE_VOLATILE_V1\n"},
		{"pressguard", "PRESSGUARD_LIVE_VOLATILE_V1\n"},
	} {
		parent := filepath.Join(etc, marker.directory)
		path := filepath.Join(parent, "live-session")
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		parentInfo, parentErr := os.Lstat(parent)
		if found || err != nil || parentErr != nil || !parentInfo.IsDir() || !info.Mode().IsRegular() || info.Size() > 128 {
			return false, errors.New("invalid or ambiguous Live storage marker")
		}
		raw, err := boundedOSRead(path, 128)
		if err != nil || string(raw) != marker.content {
			return false, errors.New("unknown Live storage profile")
		}
		found = true
	}
	return found || requested, nil
}

func inspectDestination(root *os.Root, strict bool) (Observation, string, error) {
	file, err := root.Open(".")
	if err != nil {
		return Observation{}, "", err
	}
	defer file.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(file.Fd()), &st); err != nil {
		return Observation{}, "", err
	}
	if !strict {
		return Observation{Policy: "OWNER_SELECTED_NOT_ATTESTED", Device: fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev))}, "", nil
	}
	var sx unix.Statx_t
	if err = unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &sx); err != nil || sx.Mask&unix.STATX_MNT_ID == 0 {
		return Observation{}, "", errors.New("mount identity unavailable")
	}
	device := fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev))
	raw, err := boundedOSRead("/proc/self/mountinfo", 1<<20)
	if err != nil {
		return Observation{}, "", err
	}
	fs, err := selectedMount(string(raw), sx.Mnt_id, device)
	if err != nil {
		return Observation{}, "", err
	}
	usb, err := encryptedUSB("/sys", device)
	if err != nil {
		return Observation{}, "", err
	}
	return Observation{Policy: "USB_LUKS_EXT4_OBSERVED", Filesystem: fs, Device: device, MountID: sx.Mnt_id, Encryption: "LUKS_DEVICE_MAPPER"}, usb, nil
}

func boundedOSRead(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, limit+1)
	n := 0
	for n < len(buf) {
		k, e := f.Read(buf[n:])
		n += k
		if e != nil {
			if !errors.Is(e, io.EOF) {
				return nil, e
			}
			break
		}
		if k == 0 {
			return nil, errors.New("OS source made no progress")
		}
	}
	if int64(n) > limit {
		return nil, errors.New("OS metadata exceeds profile")
	}
	return buf[:n], nil
}

func selectedMount(raw string, id uint64, device string) (string, error) {
	found := ""
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) > 4096 {
		return "", errors.New("mount table exceeds profile")
	}
	for _, line := range lines {
		parts := strings.Fields(line)
		if len(parts) < 10 {
			return "", errors.New("invalid mount table")
		}
		n, e := strconv.ParseUint(parts[0], 10, 64)
		if e != nil {
			return "", e
		}
		if n != id {
			continue
		}
		if found != "" || parts[2] != device {
			return "", errors.New("ambiguous mount identity")
		}
		sep := -1
		for i := 6; i < len(parts); i++ {
			if parts[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || len(parts) <= sep+3 || parts[sep+1] != "ext4" || !containsOption(parts[5], "rw") || !containsOption(parts[sep+3], "rw") {
			return "", errors.New("Live saves require an existing writable ext4 mount on an encrypted USB device")
		}
		found = parts[sep+1]
	}
	if found == "" {
		return "", errors.New("selected mount disappeared")
	}
	return found, nil
}

func containsOption(options, want string) bool {
	for _, s := range strings.Split(options, ",") {
		if s == want {
			return true
		}
	}
	return false
}

func encryptedUSB(sysroot, device string) (string, error) {
	node, err := filepath.EvalSymlinks(filepath.Join(sysroot, "dev/block", device))
	if err != nil {
		return "", err
	}
	base, err := filepath.Abs(filepath.Join(sysroot, "devices"))
	if err != nil {
		return "", err
	}
	inside := func(p string) bool { return strings.HasPrefix(p, base+string(os.PathSeparator)) }
	if !inside(node) {
		return "", errors.New("block device outside sysfs devices")
	}
	uuid, err := boundedOSRead(filepath.Join(node, "dm/uuid"), 1024)
	if err != nil || !regexp.MustCompile(`^CRYPT-LUKS[12]-[0-9a-fA-F]{32}-[^\r\n]+\n?$`).Match(uuid) {
		return "", errors.New("Live destination is not an observed LUKS mapping")
	}
	seen := map[string]bool{}
	for depth := 0; depth < 16; depth++ {
		if seen[node] || !inside(node) {
			return "", errors.New("ambiguous encrypted-device ancestry")
		}
		seen[node] = true
		slaves, err := os.ReadDir(filepath.Join(node, "slaves"))
		if err != nil {
			if os.IsNotExist(err) {
				if p, e := os.Stat(filepath.Join(node, "partition")); e == nil && p.Mode().IsRegular() {
					node = filepath.Dir(node)
					continue
				}
			}
			return "", err
		}
		if len(slaves) > 1 {
			return "", errors.New("multi-device encrypted mappings are not supported")
		}
		if len(slaves) == 1 {
			node, err = filepath.EvalSymlinks(filepath.Join(node, "slaves", slaves[0].Name()))
			if err != nil {
				return "", err
			}
			continue
		}
		for parent := node; inside(parent); parent = filepath.Dir(parent) {
			sub, e := filepath.EvalSymlinks(filepath.Join(parent, "subsystem"))
			if e != nil || sub != filepath.Join(sysroot, "bus/usb") {
				continue
			}
			uevent, e := boundedOSRead(filepath.Join(parent, "uevent"), 4096)
			if e == nil && strings.Contains("\n"+string(uevent), "\nDEVTYPE=usb_device\n") {
				return parent, nil
			}
		}
		return "", errors.New("encrypted destination is not backed by an observed USB device")
	}
	return "", errors.New("encrypted-device ancestry exceeds profile")
}
