// Package vault seals case files using AES-GCM and signs the complete file inventory.
package vault

import (
	"archive/zip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/earendel-dev/guard/core/integrity"
)

const maxArtifactBytes = 32 << 20
const MaxCaseEntries = 131072
const MaxManifestBytes = maxArtifactBytes
const sealedArtifactOverhead = 12 + 16 // AES-GCM nonce and authentication tag.

// Entry binds a logical artifact to both plaintext and sealed hashes.
type Entry struct {
	Name         string `json:"name"`
	SHA256       string `json:"sha256"`
	SealedSHA256 string `json:"sealed_sha256"`
	Size         int    `json:"size"`
}

// Manifest describes all available case artifacts and their signature provenance.
type Manifest struct {
	Schema    int     `json:"schema"`
	CaseID    string  `json:"case_id"`
	Entries   []Entry `json:"entries"`
	PublicKey string  `json:"public_key"`
	Signature string  `json:"signature"`
}

// Vault keeps encryption and signing material outside the evidence directory.
type Vault struct {
	Root              string
	ID                string
	key               []byte
	signing           ed25519.PrivateKey
	Entries           []Entry // Read-only to callers.
	entryIndex        map[string]int
	sealed            bool
	manifestSignature string
}

// safeName rejects path traversal, reserved names and cross-platform separators.
func safeName(name string) bool {
	if name == "" || len(name) > 120 || strings.ContainsAny(name, "/\\:\x00") || strings.HasPrefix(name, ".") {
		return false
	}
	base := strings.ToUpper(strings.SplitN(name, ".", 2)[0])
	if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9' {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// readBounded prevents raced file growth from bypassing manifest or artifact limits.
func readBounded(path string, limit int64) ([]byte, error) {
	return integrity.ReadFileBounded(path, limit)
}

// New creates a unique case and unique owner-local keys; existing cases are never reused.
func New(root, keyRoot string) (*Vault, error) {
	root, e := filepath.Abs(root)
	if e != nil {
		return nil, e
	}
	keyRoot, e = filepath.Abs(keyRoot)
	if e != nil {
		return nil, e
	}
	if root == keyRoot || strings.HasPrefix(keyRoot, root+string(os.PathSeparator)) {
		return nil, errors.New("keys must be outside the evidence root")
	}
	for _, base := range []*string{&root, &keyRoot} {
		p := *base
		if e = os.MkdirAll(p, 0700); e != nil {
			return nil, e
		}
		info, err := os.Lstat(p)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("unsafe storage root")
		}
		// Keep the same canonical paths used by recovery, including Windows
		// paths with short directory names or differently cased parents.
		p, e = filepath.EvalSymlinks(p)
		if e != nil {
			return nil, e
		}
		*base = p
	}
	if rel, err := filepath.Rel(root, keyRoot); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return nil, errors.New("keys must be outside the evidence root")
	}
	for _, p := range []string{root, keyRoot} {
		if e = restrictDirectory(p); e != nil {
			return nil, e
		}
	}
	var id [16]byte
	if _, e = rand.Read(id[:]); e != nil {
		return nil, e
	}
	caseID := hex.EncodeToString(id[:])
	path := filepath.Join(root, caseID)
	if e = os.Mkdir(path, 0700); e != nil {
		return nil, e
	}
	if e = restrictDirectory(path); e != nil {
		return nil, e
	}
	key := make([]byte, 32)
	if _, e = rand.Read(key); e != nil {
		return nil, e
	}
	_, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return nil, e
	}
	keyData, _ := json.Marshal(map[string]string{"encryption": base64.StdEncoding.EncodeToString(key), "signing": base64.StdEncoding.EncodeToString(priv)})
	defer clear(keyData)
	if e = publishPrivateFile(filepath.Join(keyRoot, caseID+".key"), ".guard-key-*.partial", keyData); e != nil {
		clear(key)
		clear(priv)
		return nil, e
	}
	return &Vault{Root: path, ID: caseID, key: key, signing: priv, Entries: []Entry{}, entryIndex: map[string]int{}}, nil
}

// exclusiveWrite refuses replacement and synchronizes content to stable storage.
func exclusiveWrite(path string, data []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	if _, e = f.Write(data); e != nil {
		return e
	}
	return f.Sync()
}

// hash returns a lowercase SHA-256 digest.
func hash(data []byte) string { s := sha256.Sum256(data); return hex.EncodeToString(s[:]) }

// Put encrypts bounded data; artifact names are authenticated as associated data.
func (v *Vault) Put(name string, data []byte) error {
	if v.sealed {
		return errors.New("case already finalized")
	}
	if !safeName(name) || len(data) > maxArtifactBytes {
		return errors.New("invalid artifact name or size")
	}
	if _, exists := v.entryIndex[name]; exists {
		return errors.New("duplicate artifact")
	}
	if len(v.Entries) >= MaxCaseEntries {
		return errors.New("case inventory is full")
	}
	block, e := aes.NewCipher(v.key)
	if e != nil {
		return e
	}
	gcm, e := cipher.NewGCM(block)
	if e != nil {
		return e
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return e
	}
	sealed := gcm.Seal(nonce, nonce, data, []byte(v.ID+"/"+name))
	if e = exclusiveWrite(filepath.Join(v.Root, name+".sealed"), sealed); e != nil {
		return e
	}
	v.entryIndex[name] = len(v.Entries)
	v.Entries = append(v.Entries, Entry{name, hash(data), hash(sealed), len(data)})
	return nil
}

// Read authenticates and decrypts a named artifact without modifying its original.
func (v *Vault) Read(name string) ([]byte, error) {
	if !safeName(name) {
		return nil, errors.New("invalid artifact name")
	}
	data, e := readBounded(filepath.Join(v.Root, name+".sealed"), 33<<20)
	if e != nil {
		return nil, e
	}
	return v.decryptArtifact(name, data)
}

func (v *Vault) decryptArtifact(name string, data []byte) ([]byte, error) {
	block, e := aes.NewCipher(v.key)
	if e != nil {
		return nil, e
	}
	gcm, e := cipher.NewGCM(block)
	if e != nil {
		return nil, e
	}
	n := gcm.NonceSize()
	if len(data) < n {
		return nil, errors.New("truncated evidence")
	}
	return gcm.Open(nil, data[:n], data[n:], []byte(v.ID+"/"+name))
}

// ReadVerified also binds plaintext to the exact inventory authenticated when the case was opened.
func (v *Vault) ReadVerified(name string) ([]byte, error) {
	index, ok := v.entryIndex[name]
	if !ok || index >= len(v.Entries) || v.Entries[index].Name != name {
		return nil, errors.New("artifact absent from authenticated inventory")
	}
	found := v.Entries[index]
	data, err := v.Read(name)
	if err != nil {
		return nil, err
	}
	if len(data) != found.Size || hash(data) != found.SHA256 {
		return nil, errors.New("plaintext evidence hash mismatch")
	}
	return data, nil
}

// ReadOnlySnapshot freezes the current in-memory inventory for an extractor
// while its caller writes new derived artifacts to the original vault.
// The caller must take the snapshot before starting concurrent reads.
func (v *Vault) ReadOnlySnapshot() *Vault {
	snapshot := &Vault{
		Root: v.Root, ID: v.ID, key: v.key, sealed: true,
		Entries: append([]Entry(nil), v.Entries...), manifestSignature: v.manifestSignature,
	}
	snapshot.indexEntries()
	return snapshot
}

// ManifestSignature pins subsequent complete exports to the originally opened case inventory.
func (v *Vault) ManifestSignature() string { return v.manifestSignature }

// Open authenticates an existing case using owner-held keys and its signed inventory.
func Open(root, keyPath string) (*Vault, error) {
	return OpenContext(context.Background(), root, keyPath)
}

func OpenContext(ctx context.Context, root, keyPath string) (*Vault, error) {
	m, e := VerifyContext(ctx, root)
	if e != nil {
		return nil, e
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return openOwnerVault(root, keyPath, m)
}

func openOwnerVault(root, keyPath string, m Manifest) (*Vault, error) {
	info, e := os.Lstat(keyPath)
	if e != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return nil, errors.New("invalid key file")
	}
	raw, e := readBounded(keyPath, 4096)
	if e != nil {
		return nil, e
	}
	defer clear(raw)
	var material map[string]string
	if e = json.Unmarshal(raw, &material); e != nil {
		return nil, e
	}
	key, e := base64.StdEncoding.DecodeString(material["encryption"])
	if e != nil || len(key) != 32 {
		return nil, errors.New("invalid encryption key")
	}
	signing, e := base64.StdEncoding.DecodeString(material["signing"])
	if e != nil || len(signing) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid signing key")
	}
	pub := ed25519.PrivateKey(signing).Public().(ed25519.PublicKey)
	if base64.StdEncoding.EncodeToString(pub) != m.PublicKey {
		return nil, errors.New("case signing identity mismatch")
	}
	v := &Vault{Root: root, ID: m.CaseID, key: key, signing: ed25519.PrivateKey(signing), Entries: m.Entries, sealed: true, manifestSignature: m.Signature}
	v.indexEntries()
	return v, nil
}

func (v *Vault) indexEntries() {
	v.entryIndex = make(map[string]int, len(v.Entries))
	for i, entry := range v.Entries {
		v.entryIndex[entry.Name] = i
	}
}

// Recover writes every authenticated plaintext artifact into a newly created directory.
// This is an explicit owner action; recovered evidence requires encrypted storage.
func Recover(root, keyPath, destination string) error {
	_, err := RecoverContext(context.Background(), root, keyPath, destination)
	return err
}

// Finalize seals the complete inventory, including the completed audit log.
func (v *Vault) Finalize() (Manifest, error) {
	if v.sealed {
		return Manifest{}, errors.New("case already finalized")
	}
	if len(v.Entries) > MaxCaseEntries {
		return Manifest{}, errors.New("case inventory exceeds supported entry count")
	}
	sort.Slice(v.Entries, func(i, j int) bool { return v.Entries[i].Name < v.Entries[j].Name })
	v.indexEntries()
	m := Manifest{Schema: 1, CaseID: v.ID, Entries: v.Entries, PublicKey: base64.StdEncoding.EncodeToString(v.signing.Public().(ed25519.PublicKey))}
	data, _ := json.Marshal(m)
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(v.signing, data))
	data, e := json.Marshal(m)
	if e == nil && len(data) <= 3<<20 {
		data, e = json.MarshalIndent(m, "", "  ")
	}
	if e != nil {
		return m, e
	}
	if len(data) > MaxManifestBytes {
		return m, errors.New("case manifest exceeds supported byte budget")
	}
	if e = publishPrivateFile(filepath.Join(v.Root, "manifest.json"), ".guard-manifest-*.partial", data); e != nil {
		return m, e
	}
	v.sealed = true
	v.manifestSignature = m.Signature
	return m, nil
}

// A key or signed manifest receives its final name only after writing and syncing the file.
func publishPrivateFile(destination, stagingPattern string, data []byte) error {
	parent := filepath.Dir(destination)
	staged, err := os.CreateTemp(parent, stagingPattern)
	if err != nil {
		return err
	}
	defer os.Remove(staged.Name())
	defer staged.Close()
	if err := integrity.RestrictFile(staged.Name()); err != nil {
		return err
	}
	if _, err := staged.Write(data); err != nil {
		return err
	}
	if err := staged.Sync(); err != nil {
		return err
	}
	if err := staged.Close(); err != nil {
		return err
	}
	return publishNoReplace(staged.Name(), destination, parent)
}

// Verify checks the signature, complete directory inventory and ciphertext hashes.
// The embedded public key proves consistency, not an independently trusted identity.
func Verify(root string) (Manifest, error) {
	return VerifyContext(context.Background(), root)
}

// SignedCaseIdentity checks the bounded manifest before a destination is chosen.
// ExportPinnedContext independently verifies the complete inventory before writing.
func SignedCaseIdentity(root string) (caseID, signature string, err error) {
	raw, err := readBounded(filepath.Join(root, "manifest.json"), MaxManifestBytes)
	if err != nil {
		return "", "", err
	}
	manifest, _, err := parseSignedManifest(raw)
	if err != nil {
		return "", "", err
	}
	return manifest.CaseID, manifest.Signature, nil
}

func VerifyContext(ctx context.Context, root string) (Manifest, error) {
	var m Manifest
	if err := ctx.Err(); err != nil {
		return m, err
	}
	data, e := readBounded(filepath.Join(root, "manifest.json"), MaxManifestBytes)
	if e != nil {
		return m, e
	}
	m, expected, e := parseSignedManifest(data)
	if e != nil {
		return m, e
	}
	for _, entry := range m.Entries {
		if err := ctx.Err(); err != nil {
			return m, err
		}
		name := entry.Name + ".sealed"
		sealedSize := int64(entry.Size) + sealedArtifactOverhead
		sample, err := integrity.SampleFileLimit(ctx, filepath.Join(root, name), sealedSize)
		if err != nil {
			return m, err
		}
		if sample.Size != sealedSize || sample.SHA256 != entry.SealedSHA256 {
			return m, fmt.Errorf("evidence integrity mismatch: %s", entry.Name)
		}
	}
	files, e := readInventory(root, len(expected))
	if e != nil {
		return m, e
	}
	if len(files) != len(expected) {
		return m, errors.New("case contains unmanifested files")
	}
	for _, f := range files {
		if !expected[f.Name()] {
			return m, errors.New("unmanifested file")
		}
	}
	return m, nil
}

func parseSignedManifest(data []byte) (Manifest, map[string]bool, error) {
	var m Manifest
	if len(data) > MaxManifestBytes {
		return m, nil, errors.New("manifest too large")
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return m, nil, err
	}
	if m.Schema != 1 || !safeName(m.CaseID) || len(m.Entries) > MaxCaseEntries {
		return m, nil, errors.New("unsupported manifest")
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil {
		return m, nil, err
	}
	pub, err := base64.StdEncoding.DecodeString(m.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return m, nil, errors.New("invalid signing key")
	}
	unsigned := m
	unsigned.Signature = ""
	data, _ = json.Marshal(unsigned)
	if !ed25519.Verify(pub, data, sig) {
		return m, nil, errors.New("manifest signature invalid")
	}
	expected := map[string]bool{"manifest.json": true}
	for _, entry := range m.Entries {
		name := entry.Name + ".sealed"
		if !safeName(entry.Name) || expected[name] || entry.Size < 0 || entry.Size > 32<<20 || len(entry.SHA256) != 64 || len(entry.SealedSHA256) != 64 {
			return m, nil, errors.New("invalid manifest entry")
		}
		if _, err := hex.DecodeString(entry.SHA256); err != nil {
			return m, nil, errors.New("invalid plaintext hash in inventory")
		}
		expected[name] = true
	}
	return m, expected, nil
}

// Export copies the entire verified encrypted case, including manifest and audit.
// Decryption keys are intentionally transferred separately by the case owner.
func Export(root, destination string) error {
	return export(context.Background(), root, destination, "", "")
}

// ExportPinned refuses a different signed case, even if it replaced the selected directory.
func ExportPinned(root, destination, caseID, signature string) error {
	return ExportPinnedContext(context.Background(), root, destination, caseID, signature)
}

func ExportPinnedContext(ctx context.Context, root, destination, caseID, signature string) error {
	if caseID == "" || signature == "" {
		return errors.New("selected case inventory required")
	}
	return export(ctx, root, destination, caseID, signature)
}

func export(ctx context.Context, root, destination, caseID, signature string) error {
	m, verifyError := VerifyContext(ctx, root)
	if verifyError != nil {
		return verifyError
	}
	if caseID != "" && (m.CaseID != caseID || m.Signature != signature) {
		return errors.New("selected case inventory changed before export")
	}
	files, err := readInventory(root, len(m.Entries)+1)
	if err != nil {
		return err
	}
	originalManifest, err := readBounded(filepath.Join(root, "manifest.json"), MaxManifestBytes)
	if err != nil {
		return err
	}
	original, _, err := parseSignedManifest(originalManifest)
	if err != nil {
		return err
	}
	if original.CaseID != m.CaseID || original.Signature != m.Signature {
		return errors.New("manifest changed during export")
	}
	return writeCaseArchive(ctx, root, destination, m, originalManifest, files, nil)
}

// writeCaseArchive copies the checked snapshot and publishes only a complete ZIP.
func writeCaseArchive(ctx context.Context, root, destination string, m Manifest, originalManifest []byte, files []os.DirEntry, beforePublish func() error) error {
	dest, e := filepath.Abs(destination)
	if e != nil {
		return e
	}
	parent, e := filepath.EvalSymlinks(filepath.Dir(dest))
	if e != nil {
		return e
	}
	if e = outsideExistingCase(parent); e != nil {
		return e
	}
	dest = filepath.Join(parent, filepath.Base(dest))
	if _, e = os.Lstat(dest); e == nil {
		return &os.PathError{Op: "export", Path: dest, Err: os.ErrExist}
	} else if !os.IsNotExist(e) {
		return e
	}
	expected := map[string]string{}
	for _, entry := range m.Entries {
		expected[entry.Name+".sealed"] = entry.SealedSHA256
	}
	expected["manifest.json"] = hash(originalManifest)
	if e = ctx.Err(); e != nil {
		return e
	}
	f, e := os.CreateTemp(parent, ".guard-export-*.partial")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = integrity.RestrictFile(f.Name()); e != nil {
		return e
	}
	z := zip.NewWriter(f)
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := readBounded(filepath.Join(root, file.Name()), 33<<20)
		if err != nil {
			return err
		}
		expectedHash, ok := expected[file.Name()]
		if !ok || hash(data) != expectedHash {
			return errors.New("case changed during export")
		}
		w, err := z.CreateHeader(&zip.FileHeader{Name: file.Name(), Method: zip.Store})
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		if err != nil {
			return err
		}
	}
	if e = z.Close(); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if beforePublish != nil {
		if e = beforePublish(); e != nil {
			return e
		}
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	return publishNoReplace(f.Name(), dest, parent)
}
