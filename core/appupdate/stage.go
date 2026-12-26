// Package appupdate verifies and stages inactive, signed Guard application builds.
package appupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/updates"
)

const (
	component   = "guard-application"
	license     = "AGPL-3.0-only"
	module      = "github.com/earendel-dev/guard"
	maxManifest = 16 << 10
)

var (
	releaseName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	commitID    = regexp.MustCompile(`^[a-f0-9]{40}$`)
	digestID    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	stageName   = regexp.MustCompile(`^application-[1-9][0-9]{0,19}-[a-f0-9]{64}$`)
)

type receiptFile struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type manifest struct {
	Schema       int                    `json:"schema"`
	Version      string                 `json:"version"`
	Platform     string                 `json:"platform"`
	SourceCommit string                 `json:"source_commit"`
	Files        map[string]receiptFile `json:"files"`
}

type Receipt struct {
	Status       string    `json:"status"`
	Sequence     uint64    `json:"sequence"`
	Version      string    `json:"version"`
	Platform     string    `json:"platform"`
	SourceCommit string    `json:"source_commit"`
	ManifestHash string    `json:"manifest_sha256"`
	Directory    string    `json:"directory"`
	Fingerprint  string    `json:"publisher_fingerprint"`
	Expires      time.Time `json:"expires"`
}

type applicationFile struct {
	name, executablePath string
	limit                int64
}

func applicationFiles() []applicationFile {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	return []applicationFile{{"guard" + ext, module, 128 << 20}, {"guard-cli" + ext, module + "/cmd/guard", 128 << 20}, {"LICENSE", "", 1 << 20}}
}

// ReadPublisherKey loads a trust key from a separately approved local path.
func ReadPublisherKey(path string) (ed25519.PublicKey, error) {
	raw, err := integrity.ReadFileBounded(path, 4096)
	if err != nil {
		return nil, err
	}
	public, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(public) != ed25519.PublicKeySize {
		return nil, errors.New("independently approved application publisher key required")
	}
	return public, nil
}

// Stage verifies an offline package and stores its signed manifest in a
// monotonic ledger after the files are fully copied and verified.
func Stage(parent context.Context, root, candidate string, key ed25519.PublicKey, installedSequence uint64) (Receipt, error) {
	var empty Receipt
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	if err := verifyDirectory(candidate); err != nil {
		return empty, err
	}
	metadata, err := integrity.ReadFileBounded(filepath.Join(candidate, "metadata.json"), 64<<10)
	if err != nil {
		return empty, err
	}
	encoded, err := integrity.ReadFileBounded(filepath.Join(candidate, "metadata.sig"), 4096)
	if err != nil {
		return empty, err
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		return empty, errors.New("invalid application update signature encoding")
	}
	if _, err := updates.VerifyMetadata(metadata, signature, key, component, installedSequence, time.Now().UTC()); err != nil {
		return empty, err
	}
	payload, err := integrity.ReadFileBounded(filepath.Join(candidate, "application.json"), maxManifest)
	if err != nil {
		return empty, err
	}
	signed, m, err := verifyManifest(metadata, signature, payload, key, installedSequence, time.Now().UTC())
	if err != nil {
		return empty, err
	}
	if err := verifyDirectory(root); err != nil {
		return empty, err
	}
	if pathsOverlap(root, candidate) {
		return empty, errors.New("application package and update store must be separate directories")
	}
	if err := verifyUpdateRoot(root); err != nil {
		return empty, err
	}
	if err := integrity.RestrictDirectory(root); err != nil {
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
	store, err := openLedger(ctx, root, key)
	if err != nil {
		return empty, err
	}
	latest, err := store.Latest(ctx, component)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return empty, err
	}
	target := stageDirectory(root, signed)
	if signed.Sequence <= latest.Sequence {
		if signed.Sequence != latest.Sequence || !bytes.Equal(metadata, latest.Metadata) || !bytes.Equal(signature, latest.Signature) {
			return empty, updates.ErrRollback
		}
		if _, _, err := store.Current(ctx, component, time.Now().UTC()); err != nil {
			return empty, err
		}
		if err := verifyFiles(ctx, target, m); err != nil {
			return empty, err
		}
		return updateReceipt("ALREADY_STAGED", target, signed, m, key), nil
	}
	if err := prepareFiles(ctx, candidate, target, m); err != nil {
		return empty, err
	}
	if _, err := store.Install(ctx, component, metadata, payload, signature, time.Now().UTC()); err != nil {
		return empty, err
	}
	return updateReceipt("STAGED", target, signed, m, key), nil
}

// Status authenticates the latest inactive application commit and its files.
func Status(ctx context.Context, root string, key ed25519.PublicKey, installedSequence uint64) (Receipt, error) {
	var empty Receipt
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := verifyDirectory(root); err != nil {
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
	signed, m, err := verifyManifest(active.Metadata, active.Signature, payload, key, installedSequence, time.Now().UTC())
	if err != nil {
		return empty, err
	}
	target := stageDirectory(root, signed)
	if err := verifyFiles(ctx, target, m); err != nil {
		return empty, err
	}
	return updateReceipt("STAGED", target, signed, m, key), nil
}

func verifyManifest(metadata, signature, payload []byte, key ed25519.PublicKey, installed uint64, now time.Time) (updates.Metadata, manifest, error) {
	m := manifest{}
	signed, err := updates.Verify(metadata, payload, signature, key, component, installed, now)
	if err != nil {
		return signed, m, err
	}
	if signed.License != license || len(payload) > maxManifest {
		return signed, m, errors.New("application update license or manifest size invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var extra json.RawMessage
	if decoder.Decode(&m) != nil || decoder.Decode(&extra) != io.EOF || m.Schema != 1 || !releaseName.MatchString(m.Version) ||
		!commitID.MatchString(m.SourceCommit) || m.Platform != runtime.GOOS+"/"+runtime.GOARCH {
		return signed, m, errors.New("unsupported application update manifest or platform")
	}
	// The canonical publisher representation has one value per field and file.
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(canonical, payload) {
		return signed, m, errors.New("application update manifest is not canonical")
	}
	files := applicationFiles()
	if len(m.Files) != len(files) {
		return signed, m, errors.New("application update must contain the desktop, CLI and license")
	}
	for _, file := range files {
		item := m.Files[file.name]
		if !digestID.MatchString(item.SHA256) || item.Size <= 0 || item.Size > file.limit {
			return signed, m, fmt.Errorf("invalid signed application file entry %s", file.name)
		}
	}
	return signed, m, nil
}

func openLedger(ctx context.Context, root string, key ed25519.PublicKey) (*updates.Store, error) {
	return updates.OpenStore(ctx, filepath.Join(root, "ledger"), map[string]ed25519.PublicKey{component: key})
}

func verifyUpdateRoot(root string) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	hasLedger, hasStage := false, false
	for _, item := range entries {
		switch name := item.Name(); {
		case name == "ledger" && item.IsDir():
			hasLedger = true
		case name == "selected" && item.IsDir():
		case name == ".application-update.lock" && item.Type().IsRegular():
		case stageName.MatchString(name) && item.IsDir():
			hasStage = true
		case strings.HasPrefix(name, ".application-pending-") && item.IsDir():
		default:
			return errors.New("application update store contains unrelated or unsafe entries")
		}
	}
	if hasStage {
		if !hasLedger {
			return errors.New("application update ledger is missing for existing staged builds")
		}
		if state, err := os.Lstat(filepath.Join(root, "ledger", "state.json")); err != nil || !state.Mode().IsRegular() {
			return errors.New("application update ledger state is missing or unsafe")
		}
	}
	return nil
}

func verifyDirectory(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\x00\r\n") {
		return errors.New("application update requires absolute canonical directories")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return errors.New("application update directory is missing or unsafe")
	}
	if resolved, err := filepath.EvalSymlinks(path); err != nil ||
		resolved != path && (runtime.GOOS != "windows" || !strings.EqualFold(resolved, path)) {
		return errors.New("application update directory has a filesystem alias")
	}
	return nil
}

func pathsOverlap(left, right string) bool {
	left, right = strings.ToLower(left), strings.ToLower(right)
	return left == right || strings.HasPrefix(left, right+string(filepath.Separator)) || strings.HasPrefix(right, left+string(filepath.Separator))
}

func stageDirectory(root string, metadata updates.Metadata) string {
	return filepath.Join(root, fmt.Sprintf("application-%d-%s", metadata.Sequence, metadata.SHA256))
}

func prepareFiles(ctx context.Context, candidate, target string, m manifest) error {
	root := filepath.Dir(target)
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		if err := verifyFiles(ctx, target, m); err != nil {
			return err
		}
		return syncDirectory(root)
	}
	pending, err := os.MkdirTemp(root, ".application-pending-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(pending)
	if err := integrity.RestrictDirectory(pending); err != nil {
		return err
	}
	for _, file := range applicationFiles() {
		part := m.Files[file.name]
		output, err := os.OpenFile(filepath.Join(pending, file.name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, copyErr := integrity.CopyVerified(ctx, filepath.Join(candidate, file.name), part.SHA256, part.Size, output)
		if err := errors.Join(copyErr, output.Sync(), output.Close()); err != nil {
			return fmt.Errorf("application update copy failed for %s: %w", file.name, err)
		}
	}
	if err := verifyFiles(ctx, pending, m); err != nil {
		return err
	}
	if err := syncDirectory(pending); err != nil {
		return err
	}
	if err := os.Rename(pending, target); err != nil {
		return err
	}
	return syncDirectory(root)
}

func verifyFiles(ctx context.Context, directory string, m manifest) error {
	if err := verifyDirectory(directory); err != nil {
		return err
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != len(m.Files) {
		return errors.New("staged application files are missing or unexpected")
	}
	for _, file := range applicationFiles() {
		path := filepath.Join(directory, file.name)
		part := m.Files[file.name]
		observed, err := integrity.SampleFileLimit(ctx, path, part.Size)
		if err != nil || observed.Size != part.Size || observed.SHA256 != part.SHA256 {
			return fmt.Errorf("application update file integrity failed for %s", file.name)
		}
		if file.executablePath != "" {
			info, err := buildinfo.ReadFile(path)
			if err != nil || !matchesBuild(info, file.executablePath, m.SourceCommit) {
				return fmt.Errorf("application build identity failed for %s", file.name)
			}
		}
	}
	return nil
}

func matchesBuild(info *buildinfo.BuildInfo, path, commit string) bool {
	if info.Path != path || info.Main.Path != module {
		return false
	}
	settings := make(map[string]string, len(info.Settings))
	for _, value := range info.Settings {
		settings[value.Key] = value.Value
	}
	return settings["vcs"] == "git" && settings["vcs.revision"] == commit && settings["vcs.modified"] == "false" &&
		settings["GOOS"] == runtime.GOOS && settings["GOARCH"] == runtime.GOARCH
}

func syncDirectory(directory string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	file, err := os.Open(directory)
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

func updateReceipt(status, directory string, signed updates.Metadata, m manifest, key ed25519.PublicKey) Receipt {
	return Receipt{status, signed.Sequence, m.Version, m.Platform, m.SourceCommit, signed.SHA256, directory, updates.KeyFingerprint(key), signed.Expires}
}
