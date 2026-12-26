//go:build linux

package vault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/earendel-dev/guard/core/storage"
	"golang.org/x/sys/unix"
)

const copyReceiptName = "copy-receipt.json"

func rootBytes(ctx context.Context, root *os.Root, name string, limit int64) ([]byte, error) {
	if !safeName(name) {
		return nil, errors.New("unsafe copy member")
	}
	f, err := root.OpenFile(name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() > limit {
		return nil, errors.New("copy member is not a bounded regular file")
	}
	data := make([]byte, 0, before.Size())
	buf := make([]byte, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, e := f.Read(buf)
		if int64(len(data)+n) > limit {
			return nil, errors.New("copy member grew beyond profile")
		}
		data = append(data, buf[:n]...)
		if e != nil {
			if !errors.Is(e, io.EOF) {
				return nil, e
			}
			break
		}
		if n == 0 {
			return nil, io.ErrNoProgress
		}
	}
	after, err := f.Stat()
	pathInfo, e := root.Lstat(name)
	if err != nil || e != nil || !os.SameFile(before, after) || !os.SameFile(after, pathInfo) || pathInfo.Mode()&os.ModeSymlink != 0 || after.Size() != int64(len(data)) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, errors.New("copy member changed while reading")
	}
	return data, nil
}

// Expected entries are regular files when true and directories when false.
func rootInventory(root *os.Root, expected map[string]bool) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	defer f.Close()
	entries, err := f.ReadDir(len(expected) + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(entries) != len(expected) {
		return errors.New("copy inventory count mismatch")
	}
	for _, entry := range entries {
		regular, known := expected[entry.Name()]
		if !known || (regular && !entry.Type().IsRegular()) || (!regular && !entry.IsDir()) {
			return errors.New("unexpected or linked copy member")
		}
	}
	return nil
}

func writeRoot(ctx context.Context, root *os.Root, name string, raw []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := root.OpenFile(name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	for pos := 0; pos < len(raw); {
		if err = ctx.Err(); err != nil {
			f.Close()
			return err
		}
		end := min(pos+(64<<10), len(raw))
		n, e := f.Write(raw[pos:end])
		pos += n
		if e != nil {
			f.Close()
			return e
		}
		if n == 0 {
			f.Close()
			return io.ErrShortWrite
		}
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncRoot(root *os.Root) error {
	f, e := root.Open(".")
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}

func privateChild(parent *os.Root, name string) (*os.Root, error) {
	if !safeName(name) {
		return nil, errors.New("unsafe new copy directory")
	}
	if err := parent.Mkdir(name, 0700); err != nil {
		return nil, err
	}
	r, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	f, err := r.Open(".")
	if err != nil {
		r.Close()
		return nil, err
	}
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil || st.Uid != uint32(os.Getuid()) || st.Mode&0777 != 0700 {
		r.Close()
		return nil, errors.New("new copy directory ownership or permissions invalid")
	}
	if err = checkCopyChild(parent, name, r); err != nil {
		r.Close()
		return nil, err
	}
	if err = syncRoot(parent); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

func checkCopyChild(parent *os.Root, name string, child *os.Root) error {
	info, err := parent.Lstat(name)
	if err != nil || !info.IsDir() {
		return errors.New("copy directory disappeared or was redirected")
	}
	opened, err := child.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		return errors.New("copy directory identity changed")
	}
	return nil
}

func copyKey(raw []byte, m Manifest) ([]byte, error) {
	var material map[string]string
	if json.Unmarshal(raw, &material) != nil || len(material) != 2 {
		return nil, errors.New("invalid owner key schema")
	}
	key, e := base64.StdEncoding.DecodeString(material["encryption"])
	if e != nil || len(key) != 32 {
		return nil, errors.New("invalid owner encryption key")
	}
	signing, e := base64.StdEncoding.DecodeString(material["signing"])
	if e != nil || len(signing) != ed25519.PrivateKeySize || !bytes.Equal(ed25519.NewKeyFromSeed(signing[:ed25519.SeedSize]), signing) || base64.StdEncoding.EncodeToString(ed25519.PrivateKey(signing).Public().(ed25519.PublicKey)) != m.PublicKey {
		return nil, errors.New("owner signing key does not match case")
	}
	return key, nil
}

func checkCopiedArtifact(key []byte, m Manifest, entry Entry, raw []byte) error {
	if hash(raw) != entry.SealedSHA256 {
		return errors.New("copied ciphertext differs from signed inventory")
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return e
	}
	gcm, e := cipher.NewGCM(block)
	if e != nil {
		return e
	}
	n := gcm.NonceSize()
	if len(raw) < n {
		return errors.New("copied artifact truncated")
	}
	plain, e := gcm.Open(nil, raw[:n], raw[n:], []byte(m.CaseID+"/"+entry.Name))
	if e != nil {
		return errors.New("owner key cannot authenticate copied evidence")
	}
	if len(plain) != entry.Size || hash(plain) != entry.SHA256 {
		return errors.New("copied plaintext differs from signed inventory")
	}
	return nil
}

func disjointCopyPaths(paths ...string) error {
	for i, a := range paths {
		for j, b := range paths {
			if i == j {
				continue
			}
			rel, e := filepath.Rel(a, b)
			if e == nil && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				return errors.New("copy destinations must stay outside source case/key storage and each other")
			}
		}
	}
	return nil
}

func requireCopySpace(root *os.Root, needed uint64) error {
	f, e := root.Open(".")
	if e != nil {
		return e
	}
	defer f.Close()
	var fs unix.Statfs_t
	if e = unix.Fstatfs(int(f.Fd()), &fs); e != nil {
		return e
	}
	if fs.Bsize <= 0 || fs.Bavail > ^uint64(0)/uint64(fs.Bsize) || fs.Bavail*uint64(fs.Bsize) < needed+(16<<20) {
		return errors.New("insufficient selected-volume space for complete verified copy")
	}
	return nil
}

func saveCaseCopy(ctx context.Context, source, keyPath, caseParent, keyParent string) (CaseCopyReceipt, error) {
	receipt := CaseCopyReceipt{Schema: 1, Status: "INCOMPLETE"}
	for _, path := range []string{source, keyPath, caseParent, keyParent} {
		if path == "" {
			return receipt, errors.New("select the source case, owner key, and both destination directories")
		}
	}
	strict, err := storage.LiveRequired()
	if err != nil {
		return receipt, err
	}
	sourceDir, err := storage.OpenDestination(source, false)
	if err != nil {
		return receipt, err
	}
	defer sourceDir.Close()
	keyDir, err := storage.OpenDestination(filepath.Dir(keyPath), false)
	if err != nil {
		return receipt, err
	}
	defer keyDir.Close()
	caseTarget, err := storage.OpenDestination(caseParent, strict)
	if err != nil {
		return receipt, err
	}
	defer caseTarget.Close()
	keyTarget, err := storage.OpenDestination(keyParent, strict)
	if err != nil {
		return receipt, err
	}
	defer keyTarget.Close()
	if err = storage.Separate(caseTarget, keyTarget); err != nil {
		return receipt, err
	}
	for _, destination := range []string{caseTarget.Path, keyTarget.Path} {
		if err = disjointCopyPaths(destination, sourceDir.Path, keyDir.Path); err != nil {
			return receipt, err
		}
	}
	m, err := VerifyContext(ctx, sourceDir.Path)
	if err != nil {
		return receipt, err
	}
	if len(m.Entries) == 0 {
		return receipt, errors.New("nonempty finalized case required for key authentication")
	}
	manifest, err := rootBytes(ctx, sourceDir.Root, "manifest.json", MaxManifestBytes)
	if err != nil {
		return receipt, err
	}
	pinned, expected, err := parseSignedManifest(manifest)
	if err != nil || pinned.Signature != m.Signature || pinned.CaseID != m.CaseID {
		return receipt, errors.New("source inventory changed")
	}
	keyRaw, err := rootBytes(ctx, keyDir.Root, filepath.Base(keyPath), 4096)
	if err != nil {
		return receipt, err
	}
	key, err := copyKey(keyRaw, m)
	if err != nil {
		return receipt, err
	}
	first, err := rootBytes(ctx, sourceDir.Root, m.Entries[0].Name+".sealed", 33<<20)
	if err != nil {
		return receipt, err
	}
	if err = checkCopiedArtifact(key, m, m.Entries[0], first); err != nil {
		return receipt, err
	}
	needed := uint64(len(manifest))
	for _, entry := range m.Entries {
		needed += uint64(entry.Size) + 64
	}
	if err = rootInventory(sourceDir.Root, expected); err != nil {
		return receipt, err
	}
	if err = requireCopySpace(caseTarget.Root, needed); err != nil {
		return receipt, err
	}
	if err = requireCopySpace(keyTarget.Root, 4096); err != nil {
		return receipt, err
	}
	if err = caseTarget.Check(); err != nil {
		return receipt, err
	}
	if err = keyTarget.Check(); err != nil {
		return receipt, err
	}
	var random [8]byte
	if _, err = rand.Read(random[:]); err != nil {
		return receipt, err
	}
	suffix := m.CaseID + "-" + hex.EncodeToString(random[:])
	caseName, keyName := "guard-case-"+suffix, "guard-key-"+suffix
	receipt.CaseID = m.CaseID
	receipt.CaseDirectory = filepath.Join(caseTarget.Path, caseName)
	receipt.KeyDirectory = filepath.Join(keyTarget.Path, keyName)
	receipt.CaseStorage = caseTarget.Observation
	receipt.KeyStorage = keyTarget.Observation
	receipt.ManifestSHA256 = hash(manifest)
	receipt.Signature = m.Signature
	receipt.KeySHA256 = hash(keyRaw)
	pub, _ := base64.StdEncoding.DecodeString(m.PublicKey)
	receipt.SigningFingerprint = hash(pub)
	container, err := privateChild(caseTarget.Root, caseName)
	if err != nil {
		return receipt, err
	}
	defer container.Close()
	copyRoot, err := privateChild(container, "case")
	if err != nil {
		return receipt, err
	}
	defer copyRoot.Close()
	keys, err := privateChild(keyTarget.Root, keyName)
	if err != nil {
		return receipt, err
	}
	defer keys.Close()
	if err = writeRoot(ctx, keys, m.CaseID+".key", keyRaw); err != nil {
		return receipt, err
	}
	for _, entry := range m.Entries {
		if err = caseTarget.Check(); err != nil {
			return receipt, err
		}
		if err = keyTarget.Check(); err != nil {
			return receipt, err
		}
		raw, e := rootBytes(ctx, sourceDir.Root, entry.Name+".sealed", 33<<20)
		if e != nil {
			return receipt, e
		}
		if hash(raw) != entry.SealedSHA256 {
			return receipt, errors.New("source artifact changed before copy")
		}
		if err = writeRoot(ctx, copyRoot, entry.Name+".sealed", raw); err != nil {
			return receipt, err
		}
		saved, e := rootBytes(ctx, copyRoot, entry.Name+".sealed", 33<<20)
		if e != nil {
			return receipt, e
		}
		if err = checkCopiedArtifact(key, m, entry, saved); err != nil {
			return receipt, err
		}
		receipt.Artifacts++
		receipt.Bytes += int64(len(saved))
	}
	if err = writeRoot(ctx, copyRoot, "manifest.json", manifest); err != nil {
		return receipt, err
	}
	if err = rootInventory(copyRoot, expected); err != nil {
		return receipt, err
	}
	for _, pair := range []struct {
		r          *os.Root
		name, want string
		limit      int64
	}{{sourceDir.Root, "manifest.json", receipt.ManifestSHA256, MaxManifestBytes}, {copyRoot, "manifest.json", receipt.ManifestSHA256, MaxManifestBytes}, {keyDir.Root, filepath.Base(keyPath), receipt.KeySHA256, 4096}, {keys, m.CaseID + ".key", receipt.KeySHA256, 4096}} {
		raw, e := rootBytes(ctx, pair.r, pair.name, pair.limit)
		if e != nil || hash(raw) != pair.want {
			return receipt, errors.New("source or saved manifest/key changed during copy")
		}
	}
	if err = rootInventory(sourceDir.Root, expected); err != nil {
		return receipt, err
	}
	for _, entry := range m.Entries {
		raw, e := rootBytes(ctx, sourceDir.Root, entry.Name+".sealed", 33<<20)
		if e != nil || hash(raw) != entry.SealedSHA256 {
			return receipt, errors.New("source changed before copy completion")
		}
	}
	for _, d := range []*storage.Destination{sourceDir, keyDir, caseTarget, keyTarget} {
		if err = d.Check(); err != nil {
			return receipt, err
		}
	}
	for _, r := range []*os.Root{copyRoot, keys, container, caseTarget.Root, keyTarget.Root} {
		if err = syncRoot(r); err != nil {
			return receipt, err
		}
	}
	if err = checkCopyChild(caseTarget.Root, caseName, container); err != nil {
		return receipt, err
	}
	if err = checkCopyChild(container, "case", copyRoot); err != nil {
		return receipt, err
	}
	if err = checkCopyChild(keyTarget.Root, keyName, keys); err != nil {
		return receipt, err
	}
	if err = rootInventory(keys, map[string]bool{m.CaseID + ".key": true}); err != nil {
		return receipt, err
	}
	if err = ctx.Err(); err != nil {
		return receipt, err
	}
	receipt.Status = "COMPLETE"
	stored := receipt
	stored.CaseDirectory, stored.KeyDirectory = "", ""
	stored.KeyStorage = storage.Observation{}
	encoded, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		receipt.Status = "INCOMPLETE"
		return receipt, err
	}
	if err = writeRoot(ctx, container, copyReceiptName, encoded); err != nil {
		receipt.Status = "INCOMPLETE"
		return receipt, err
	}
	if err = syncRoot(container); err != nil {
		receipt.Status = "INCOMPLETE"
		return receipt, err
	}
	if err = caseTarget.Check(); err != nil {
		receipt.Status = "INCOMPLETE"
		return receipt, err
	}
	if err = keyTarget.Check(); err != nil {
		receipt.Status = "INCOMPLETE"
		return receipt, err
	}
	return receipt, nil
}

func verifyCaseCopy(ctx context.Context, caseDirectory, keyDirectory string) (receipt CaseCopyReceipt, result error) {
	receipt = CaseCopyReceipt{Schema: 1, Status: "INCOMPLETE"}
	defer func() {
		if result != nil {
			receipt.Status = "INCOMPLETE"
		}
	}()
	if caseDirectory == "" || keyDirectory == "" {
		return receipt, errors.New("select the saved case and saved key directories")
	}
	c, err := storage.OpenDestination(caseDirectory, false)
	if err != nil {
		return receipt, err
	}
	defer c.Close()
	k, err := storage.OpenDestination(keyDirectory, false)
	if err != nil {
		return receipt, err
	}
	defer k.Close()
	if err = storage.Separate(c, k); err != nil {
		return receipt, err
	}
	raw, err := rootBytes(ctx, c.Root, copyReceiptName, 64<<10)
	if err != nil {
		return receipt, err
	}
	if json.Unmarshal(raw, &receipt) != nil || receipt.Schema != 1 || receipt.Status != "COMPLETE" || !safeName(receipt.CaseID) {
		return receipt, errors.New("complete saved-copy receipt required")
	}
	if err = rootInventory(c.Root, map[string]bool{"case": false, copyReceiptName: true}); err != nil {
		return receipt, err
	}
	if err = rootInventory(k.Root, map[string]bool{receipt.CaseID + ".key": true}); err != nil {
		return receipt, err
	}
	copyRoot, err := c.Root.OpenRoot("case")
	if err != nil {
		return receipt, err
	}
	defer copyRoot.Close()
	manifest, err := rootBytes(ctx, copyRoot, "manifest.json", MaxManifestBytes)
	if err != nil || hash(manifest) != receipt.ManifestSHA256 {
		return receipt, errors.New("saved manifest differs from receipt")
	}
	m, expected, err := parseSignedManifest(manifest)
	if err != nil {
		return receipt, err
	}
	if len(m.Entries) == 0 || m.Signature != receipt.Signature || m.CaseID != receipt.CaseID || len(m.Entries) != receipt.Artifacts {
		return receipt, errors.New("saved case contradicts receipt")
	}
	if err = rootInventory(copyRoot, expected); err != nil {
		return receipt, err
	}
	keyRaw, err := rootBytes(ctx, k.Root, receipt.CaseID+".key", 4096)
	if err != nil || hash(keyRaw) != receipt.KeySHA256 {
		return receipt, errors.New("saved owner key differs from receipt")
	}
	key, err := copyKey(keyRaw, m)
	if err != nil {
		return receipt, err
	}
	pub, _ := base64.StdEncoding.DecodeString(m.PublicKey)
	if hash(pub) != receipt.SigningFingerprint {
		return receipt, errors.New("signing fingerprint differs from receipt")
	}
	var total int64
	for _, entry := range m.Entries {
		raw, e := rootBytes(ctx, copyRoot, entry.Name+".sealed", 33<<20)
		if e != nil {
			return receipt, e
		}
		if err = checkCopiedArtifact(key, m, entry, raw); err != nil {
			return receipt, err
		}
		total += int64(len(raw))
	}
	if total != receipt.Bytes {
		return receipt, errors.New("saved byte accounting differs from receipt")
	}
	if err = checkCopyChild(c.Root, "case", copyRoot); err != nil {
		return receipt, err
	}
	if err = c.Check(); err != nil {
		return receipt, err
	}
	if err = k.Check(); err != nil {
		return receipt, err
	}
	// Saved paths are historical labels, never authority to read a file elsewhere.
	receipt.CaseDirectory = c.Path
	receipt.KeyDirectory = k.Path
	receipt.CaseStorage = c.Observation
	receipt.KeyStorage = k.Observation
	return receipt, nil
}
