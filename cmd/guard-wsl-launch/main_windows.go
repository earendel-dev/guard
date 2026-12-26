//go:build windows

// guard-wsl-launch opens the local development desktop without a console.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

func runningDistributions(raw []byte) ([]string, error) {
	text := string(raw)
	if bytes.IndexByte(raw, 0) >= 0 || bytes.HasPrefix(raw, []byte{0xff, 0xfe}) {
		if len(raw)%2 != 0 {
			return nil, fmt.Errorf("truncated WSL distribution inventory; no automatic restart")
		}
		words := make([]uint16, len(raw)/2)
		for i := range words {
			words[i] = binary.LittleEndian.Uint16(raw[i*2:])
		}
		text = string(utf16.Decode(words))
	}
	if strings.ContainsRune(text, 0) {
		return nil, fmt.Errorf("invalid WSL distribution inventory; no automatic restart")
	}
	var names []string
	for _, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}
	return names, nil
}

func hiddenCommand(path string, args ...string) *exec.Cmd {
	command := exec.Command(path, args...)
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return command
}

// launch resets the VM only when WSL itself reports no running distributions.
// In particular, it never shuts down a busy distro to repair graphics.
const desktopStart = `if [ -r /mnt/wslg/weston.log ] && [ "$(awk '/RDP backend: use_gfxredir = / {state=$NF} END {print state}' /mnt/wslg/weston.log)" = 0 ]; then
echo 'WSLg COPY MODE: shared-memory graphics failed. Save WSL work, run wsl.exe --shutdown from Windows, then retry.' >&2
exit 78
fi
exec bash "$1"`

func launch(wsl, distribution, script string, log *os.File) error {
	command := hiddenCommand(wsl, "--list", "--running", "--quiet")
	raw, err := command.Output()
	if err != nil {
		return fmt.Errorf("cannot inspect running WSL distributions: %w", err)
	}
	names, err := runningDistributions(raw)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		fmt.Fprintln(log, "No running distributions; resetting idle WSL graphics transport.")
		command = hiddenCommand(wsl, "--shutdown")
		command.Stdout, command.Stderr = log, log
		if err = command.Run(); err != nil {
			return fmt.Errorf("idle WSL restart failed: %w", err)
		}
	} else {
		fmt.Fprintln(log, "Running WSL work retained; no VM shutdown.")
	}
	// The path is an argv value, never interpolated into shell source.
	command = hiddenCommand(wsl, "-d", distribution, "--exec", "bash", "-c", desktopStart, "guard-wsl-launch", script)
	command.Stdout, command.Stderr = log, log
	if err = command.Run(); err != nil {
		return fmt.Errorf("Guard launch failed: %w. See %s. If the log reports WSLg COPY MODE, save all WSL work, run wsl.exe --shutdown and retry", err, log.Name())
	}
	return nil
}

func notify(err error) {
	message, _ := syscall.UTF16PtrFromString(err.Error())
	title, _ := syscall.UTF16PtrFromString("Guard - WSL2")
	_, _, _ = syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(message)), uintptr(unsafe.Pointer(title)), 0x10)
}

func main() {
	distribution := flag.String("distribution", "Ubuntu-24.04", "existing WSL development distribution")
	script := flag.String("launcher", "", "absolute Linux path of the reviewed local Bash launcher")
	flag.Parse()
	if !strings.HasPrefix(*script, "/") || strings.ContainsAny(*script, "\x00\r\n") || strings.TrimSpace(*distribution) == "" {
		notify(fmt.Errorf("select a distribution and an absolute Linux launcher path"))
		os.Exit(1)
	}
	executable, err := os.Executable()
	if err != nil {
		notify(err)
		os.Exit(1)
	}
	log, err := os.OpenFile(filepath.Join(filepath.Dir(executable), "wsl-desktop-launch.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		notify(err)
		os.Exit(1)
	}
	defer log.Close()
	fmt.Fprintln(log, "Launch", time.Now().UTC().Format(time.RFC3339))
	wsl := filepath.Join(os.Getenv("WINDIR"), "System32", "wsl.exe")
	if err = launch(wsl, *distribution, *script, log); err != nil {
		fmt.Fprintln(log, err)
		log.Sync()
		notify(err)
		os.Exit(1)
	}
}
