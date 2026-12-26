//go:build desktop

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"github.com/earendel-dev/guard/core/appupdate"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// The launcher supplies the store and publisher key. The webview can choose
// a package directory and select the exact sequence and digest it reviewed.
func (d *Desktop) ApplicationUpdatesEnabled() bool {
	return d.service != nil && os.Getenv("GUARD_VOLATILE_SESSION") != "1" && os.Getenv("PRESSGUARD_VOLATILE_SESSION") != "1" &&
		filepath.IsAbs(os.Getenv("GUARD_APPLICATION_UPDATE_ROOT")) && filepath.IsAbs(os.Getenv("GUARD_APPLICATION_TRUST_KEY"))
}

type ApplicationUpdateReview struct {
	Version      string `json:"version"`
	Sequence     string `json:"sequence"`
	ManifestHash string `json:"manifest_sha256"`
}

func (d *Desktop) StageApplicationUpdate(language string) (*ApplicationUpdateReview, error) {
	if !d.ApplicationUpdatesEnabled() {
		return nil, errors.New("this installation has no approved application update publisher")
	}
	path, err := runtime.OpenDirectoryDialog(d.ctx, runtime.OpenDialogOptions{Title: dialogText(language, "chooseApplicationUpdate")})
	if err != nil || path == "" {
		return nil, err
	}
	root, trust, installed, err := applicationUpdateSettings()
	if err != nil {
		return nil, err
	}
	key, err := appupdate.ReadPublisherKey(trust)
	if err != nil {
		return nil, err
	}
	result, err := appupdate.Stage(d.ctx, root, path, key, installed)
	if err != nil {
		return nil, err
	}
	return &ApplicationUpdateReview{Version: result.Version, Sequence: strconv.FormatUint(result.Sequence, 10), ManifestHash: result.ManifestHash}, nil
}

func (d *Desktop) SelectApplicationUpdate(sequence string, digest string) error {
	if !d.ApplicationUpdatesEnabled() {
		return errors.New("this installation has no approved application update publisher")
	}
	reviewed, err := strconv.ParseUint(sequence, 10, 64)
	if err != nil {
		return err
	}
	root, trust, installed, err := applicationUpdateSettings()
	if err != nil {
		return err
	}
	key, err := appupdate.ReadPublisherKey(trust)
	if err != nil {
		return err
	}
	_, err = appupdate.Select(d.ctx, root, key, installed, reviewed, digest)
	return err
}

func applicationUpdateSettings() (root, trust string, installed uint64, err error) {
	root, trust = os.Getenv("GUARD_APPLICATION_UPDATE_ROOT"), os.Getenv("GUARD_APPLICATION_TRUST_KEY")
	if configured := os.Getenv("GUARD_APPLICATION_INSTALLED_SEQUENCE"); configured != "" {
		installed, err = strconv.ParseUint(configured, 10, 64)
	}
	return
}
