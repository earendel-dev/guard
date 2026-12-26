//go:build linux

package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLiveStorageMarker(t *testing.T) {
	for _, tc := range []struct{ dir, content string }{
		{"guard", "GUARD_LIVE_VOLATILE_V1\n"},
		{"pressguard", "PRESSGUARD_LIVE_VOLATILE_V1\n"},
	} {
		t.Run(tc.dir, func(t *testing.T) {
			etc := t.TempDir()
			if strict, err := liveRequired(etc, false); err != nil || strict {
				t.Fatalf("installed mode: %t, %v", strict, err)
			}
			if strict, err := liveRequired(etc, true); err != nil || !strict {
				t.Fatalf("explicit Live mode: %t, %v", strict, err)
			}
			parent := filepath.Join(etc, tc.dir)
			if err := os.Mkdir(parent, 0700); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(parent, "live-session")
			if err := os.WriteFile(marker, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			if strict, err := liveRequired(etc, false); err != nil || !strict {
				t.Fatalf("marker must require strict storage even without environment: %t, %v", strict, err)
			}
			if err := os.WriteFile(marker, []byte("unexpected profile"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := liveRequired(etc, false); err == nil {
				t.Fatal("malformed marker was accepted")
			}
		})
	}
}

func TestSelectedMount(t *testing.T) {
	record := "30 22 253:0 / /media/owner/case rw,nosuid shared:7 - ext4 /dev/dm-0 rw\n"
	if fs, err := selectedMount(record, 30, "253:0"); err != nil || fs != "ext4" {
		t.Fatalf("writable ext4 mount rejected: %q, %v", fs, err)
	}
	for _, invalid := range []string{
		strings.Replace(record, "253:0", "253:1", 1),
		strings.Replace(record, "ext4", "tmpfs", 1),
		strings.Replace(record, "rw,nosuid", "ro,nosuid", 1),
		record + record,
	} {
		if _, err := selectedMount(invalid, 30, "253:0"); err == nil {
			t.Fatalf("invalid mount accepted: %q", invalid)
		}
	}
}

func TestEncryptedUSBDeviceAncestry(t *testing.T) {
	sysroot := t.TempDir()
	usb := filepath.Join(sysroot, "devices", "pci", "usb1", "1-1")
	disk := filepath.Join(usb, "host", "block", "sda")
	partition := filepath.Join(disk, "sda1")
	mapping := filepath.Join(sysroot, "devices", "virtual", "block", "dm-0")
	for _, name := range []string{filepath.Join(mapping, "dm"), filepath.Join(mapping, "slaves"), filepath.Join(disk, "slaves"), partition, filepath.Join(sysroot, "dev", "block"), filepath.Join(sysroot, "bus", "usb")} {
		if err := os.MkdirAll(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string]string{
		filepath.Join(mapping, "dm", "uuid"):  "CRYPT-LUKS2-0123456789abcdef0123456789abcdef-case\n",
		filepath.Join(partition, "partition"): "1\n",
		filepath.Join(usb, "uevent"):          "DEVTYPE=usb_device\n",
	} {
		if err := os.WriteFile(name, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range map[string]string{
		filepath.Join(sysroot, "dev", "block", "253:0"): mapping,
		filepath.Join(mapping, "slaves", "sda1"):        partition,
		filepath.Join(usb, "subsystem"):                 filepath.Join(sysroot, "bus", "usb"),
	} {
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	if observed, err := encryptedUSB(sysroot, "253:0"); err != nil || observed != usb {
		t.Fatalf("encrypted USB device not recognised: %q, %v", observed, err)
	}
	if err := os.Remove(filepath.Join(usb, "subsystem")); err != nil {
		t.Fatal(err)
	}
	if _, err := encryptedUSB(sysroot, "253:0"); err == nil {
		t.Fatal("accepted an encrypted device without USB ancestry")
	}
}
