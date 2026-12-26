package appupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/updates"
)

// Launch starts the selected signed desktop with the owner's normal environment.
func Launch(ctx context.Context, root string, key ed25519.PublicKey) error {
	path, err := launchPath(ctx, root, key)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	command := exec.Command(path)
	command.Dir = filepath.Dir(path)
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	if runtime.GOOS != "windows" {
		return command.Run()
	}
	if err := command.Start(); err != nil {
		return err
	}
	return command.Process.Release()
}

// Select records an explicitly reviewed, staged build for the next launch.
// It does not replace, stop or restart a running application.
func Select(parent context.Context, root string, key ed25519.PublicKey, installed, sequence uint64, digest string) (Receipt, error) {
	var empty Receipt
	if sequence == 0 || !digestID.MatchString(digest) {
		return empty, errors.New("reviewed application sequence and manifest SHA-256 required")
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	if err := verifyDirectory(root); err != nil {
		return empty, err
	}
	release, err := configuration.TryMaintenanceLock(filepath.Join(root, ".application-update.lock"))
	if err != nil {
		return empty, err
	}
	defer release()
	if err := verifyUpdateRoot(root); err != nil {
		return empty, err
	}
	store, err := existingAppLedger(ctx, filepath.Join(root, "ledger"), key)
	if err != nil {
		return empty, err
	}
	active, payload, err := store.Current(ctx, component, time.Now().UTC())
	if err != nil {
		return empty, err
	}
	if active.Sequence != sequence || active.SHA256 != digest {
		return empty, errors.New("staged application changed since review")
	}
	signed, m, err := verifyManifest(active.Metadata, active.Signature, payload, key, installed, time.Now().UTC())
	if err != nil {
		return empty, err
	}
	directory := stageDirectory(root, signed)
	if err := verifyFiles(ctx, directory, m); err != nil {
		return empty, err
	}
	for _, file := range applicationFiles() {
		if file.executablePath != "" {
			if err := enableApplicationFile(ctx, filepath.Join(directory, file.name), m.Files[file.name]); err != nil {
				return empty, err
			}
		}
	}
	selection, err := updates.OpenStore(ctx, filepath.Join(root, "selected"), map[string]ed25519.PublicKey{component: key})
	if err != nil {
		return empty, err
	}
	already, err := selection.Latest(ctx, component)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return empty, err
	}
	if already.Sequence == signed.Sequence && bytes.Equal(already.Metadata, active.Metadata) && bytes.Equal(already.Signature, active.Signature) {
		if _, _, err := selection.Current(ctx, component, time.Time{}); err != nil {
			return empty, err
		}
		return updateReceipt("ALREADY_SELECTED", directory, signed, m, key), nil
	}
	if _, err := selection.Install(ctx, component, active.Metadata, payload, active.Signature, time.Now().UTC()); err != nil {
		return empty, err
	}
	return updateReceipt("SELECTED", directory, signed, m, key), nil
}

// launchPath rechecks the prior owner selection and returns only its verified desktop.
// Expiry applies when changing the selection. Established builds can run offline.
func launchPath(parent context.Context, root string, key ed25519.PublicKey) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	if err := verifyDirectory(root); err != nil {
		return "", err
	}
	selection, err := existingAppLedger(ctx, filepath.Join(root, "selected"), key)
	if err != nil {
		return "", err
	}
	active, payload, err := selection.Current(ctx, component, time.Time{})
	if err != nil {
		return "", err
	}
	signed, m, err := verifyManifest(active.Metadata, active.Signature, payload, key, 0, time.Time{})
	if err != nil {
		return "", err
	}
	directory := stageDirectory(root, signed)
	if err := verifyFiles(ctx, directory, m); err != nil {
		return "", err
	}
	return filepath.Join(directory, applicationFiles()[0].name), nil
}

func existingAppLedger(ctx context.Context, directory string, key ed25519.PublicKey) (*updates.Store, error) {
	if err := verifyDirectory(directory); err != nil {
		return nil, err
	}
	if state, err := os.Lstat(filepath.Join(directory, "state.json")); err != nil || !state.Mode().IsRegular() {
		return nil, errors.New("application update ledger is missing or unsafe")
	}
	return updates.OpenStore(ctx, directory, map[string]ed25519.PublicKey{component: key})
}

func enableApplicationFile(ctx context.Context, path string, expected receiptFile) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	sample, err := integrity.SampleFileLimit(ctx, path, expected.Size)
	if err != nil || sample.SHA256 != expected.SHA256 {
		return errors.New("selected application changed before granting execute permission")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !os.SameFile(info, sample.Info) {
		return errors.New("selected application changed before granting execute permission")
	}
	if err := file.Chmod(0700); err != nil {
		return err
	}
	return file.Sync()
}
