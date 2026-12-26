// Package storage observes selected destination boundaries; it is not host attestation.
package storage

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

type Observation struct {
	Policy     string `json:"policy"`
	Filesystem string `json:"filesystem,omitempty"`
	Device     string `json:"device,omitempty"`
	MountID    uint64 `json:"mount_id,omitempty"`
	Encryption string `json:"encryption,omitempty"`
}

// Destination retains the selected directory while paths and mount state are rechecked.
type Destination struct {
	Root        *os.Root
	Path        string
	Observation Observation
	info        os.FileInfo
	strict      bool
	usb         string
}

func liveRequested() bool {
	return os.Getenv("GUARD_VOLATILE_SESSION") == "1" || os.Getenv("PRESSGUARD_VOLATILE_SESSION") == "1"
}

func OpenDestination(path string, strict bool) (*Destination, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	for p := abs; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("destination must be an existing ordinary directory without linked ancestors")
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	info, err := root.Stat(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	d := &Destination{Root: root, Path: abs, info: info, strict: strict}
	d.Observation, d.usb, err = inspectDestination(root, strict)
	if err != nil {
		root.Close()
		return nil, err
	}
	if err = d.Check(); err != nil {
		root.Close()
		return nil, err
	}
	return d, nil
}

func (d *Destination) Close() error { return d.Root.Close() }

func (d *Destination) Check() error {
	info, err := os.Lstat(d.Path)
	if err != nil || !os.SameFile(info, d.info) || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("selected destination was replaced or detached")
	}
	for p := filepath.Dir(d.Path); ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("selected destination ancestor changed")
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	current, usb, err := inspectDestination(d.Root, d.strict)
	if err != nil {
		return err
	}
	if current != d.Observation || usb != d.usb {
		return errors.New("destination storage identity changed")
	}
	return nil
}

func Separate(a, b *Destination) error {
	if os.SameFile(a.info, b.info) {
		return errors.New("case and owner key require separate destination directories")
	}
	for _, pair := range [][2]string{{a.Path, b.Path}, {b.Path, a.Path}} {
		rel, err := filepath.Rel(pair[0], pair[1])
		if err == nil && rel != ".." && !filepath.IsAbs(rel) && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return errors.New("case and owner-key destinations must not contain each other")
		}
	}
	return nil
}
