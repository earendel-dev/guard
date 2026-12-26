//go:build linux && amd64

package investigation

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func hasCheckStatus(checks []model.Check, id, status string) bool {
	return slices.ContainsFunc(checks, func(check model.Check) bool { return check.ID == id && check.Status == status })
}

func TestIOSBackupPasswordWithReviewedMVT(t *testing.T) {
	runtime := os.Getenv("GUARD_TEST_MVT_RUNTIME")
	if runtime == "" {
		t.Skip("reviewed MVT package required")
	}
	root := t.TempDir()
	source := filepath.Join(root, "fixture")
	const password = "synthetic backup password"
	const message = "synthetic encrypted member"
	const generate = `
import hashlib, pathlib, plistlib, sqlite3, struct, sys, tarfile

archive, dir_name, password, content = sys.argv[1:]
workspace = pathlib.Path(dir_name)
workspace.mkdir()
crypto = workspace.parent / "crypto"
with tarfile.open(archive) as runtime:
    runtime.extractall(crypto, (m for m in runtime if m.name.startswith("Crypto/")), filter="data")
sys.path.insert(0, str(crypto))
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

def wrap(key, data):
    return AES.new(key, AES.MODE_KW).seal(data)

def encrypt(data, key):
    return AES.new(key, AES.MODE_CBC, bytes(16)).encrypt(pad(data, 16))

def tlv(tag, value):
    if isinstance(value, int):
        value = struct.pack(">I", value)
    return tag.encode() + struct.pack(">I", len(value)) + value

derived = hashlib.pbkdf2_hmac("sha256", password.encode(), b"a"*20, 1000)
derived = hashlib.pbkdf2_hmac("sha1", derived, b"b"*20, 1000, 32)
class_key, manifest_key, file_key = b"c"*32, b"m"*32, b"f"*32
bag = b"".join(tlv(tag, value) for tag, value in [
    ("TYPE", 1), ("UUID", b"u"*16), ("WRAP", 2),
    ("DPSL", b"a"*20), ("DPIC", 1000), ("SALT", b"b"*20), ("ITER", 1000),
    ("UUID", b"v"*16), ("CLAS", 1), ("WRAP", 2), ("WPKY", wrap(derived, class_key)),
])
manifest = {"IsEncrypted": True, "Version": "9.1", "BackupKeyBag": bag,
            "ManifestKey": struct.pack("<i", 1) + wrap(class_key, manifest_key)}
(workspace/"Manifest.plist").write_bytes(plistlib.dumps(manifest))
(workspace/"Info.plist").write_bytes(plistlib.dumps({"Product Type":"iPhone15,2","Product Version":"18.0","Device Name":"Synthetic"}))
(workspace/"Status.plist").write_bytes(plistlib.dumps({"SnapshotState":"finished"}))
meta = {"$top": {"root": plistlib.UID(0)}, "$objects": [
    {"Size": len(content), "ProtectionClass": 1, "EncryptionKey": plistlib.UID(1)},
    {"NS.data": struct.pack("<i", 1) + wrap(class_key, file_key)}
]}
with sqlite3.connect(workspace/"Manifest.db") as db:
    db.execute("CREATE TABLE Files(fileID TEXT,domain TEXT,relativePath TEXT,flags INTEGER,file BLOB)")
    for relative in ("Library/fixture.txt", "Library/control.txt"):
        file_id = hashlib.sha1(("HomeDomain-"+relative).encode()).hexdigest()
        db.execute("INSERT INTO Files VALUES (?,?,?,?,?)", (file_id,"HomeDomain",relative,1,plistlib.dumps(meta,fmt=plistlib.FMT_BINARY)))
        (workspace/file_id[:2]).mkdir(exist_ok=True)
        (workspace/file_id[:2]/file_id).write_bytes(encrypt(content.encode(), file_key))
manifest_db = workspace/"Manifest.db"
manifest_db.write_bytes(encrypt(manifest_db.read_bytes(), manifest_key))
`
	python, err := filepath.EvalSymlinks("/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(python, "-c", generate, runtime, source, password, message).CombinedOutput(); err != nil {
		t.Fatalf("could not generate the inert fixture: %v %s", err, output)
	}
	hash := func(name string) string {
		t.Helper()
		value, err := integrity.Digest(name)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	worker, err := filepath.Abs("../../modules/mvt_offline/analyze.py")
	if err != nil {
		t.Fatal(err)
	}
	version := os.Getenv("GUARD_TEST_MVT_VERSION")
	if version == "" {
		version = mvtNextVersion
	}
	c := Config{Python: python, PythonSHA256: hash(python),
		EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"),
		PythonSandbox: &process.SandboxConfig{BubblewrapSHA256: hash("/usr/bin/bwrap"), PrlimitSHA256: hash("/usr/bin/prlimit")},
		MVT: &modules.MVTConfig{Script: worker, SHA256: hash(worker), Version: version,
			Runtime: process.PythonRuntime{Archive: runtime, SHA256: hash(runtime)}},
		IOC: syntheticIOC(t, filepath.Join(root, "ioc")),
	}
	ctx := context.Background()
	if wrong, _, err := ImportIOSBackupWithPassword(ctx, c, source, true, []byte("wrong synthetic password")); err != nil ||
		wrong == nil || !hasCheckStatus(wrong.Checks, "ios-backup-decryption", "FAILED") || !wrong.Acquisition.Saved.Complete {
		t.Fatalf("wrong password failed to preserve original: %+v %v", wrong, err)
	}
	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	if err := filepath.WalkDir(source, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		relative, err := filepath.Rel(source, p)
		if err != nil {
			return err
		}
		entry, err := z.Create("Backup/" + relative)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		_, err = entry.Write(data)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	selected := filepath.Join(root, "original.zip")
	if err := os.WriteFile(selected, archive.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	r, casePath, err := ImportIOSBackupWithPassword(ctx, c, selected, true, []byte(password))
	if err != nil || r == nil || !hasCheckStatus(r.Checks, "ios-backup-decryption", "COMPLETED") ||
		!hasCheckStatus(r.Checks, "mvt", "PARTIAL") {
		t.Fatalf("valid encrypted backup did not unlock and run MVT: %+v %v", r, err)
	}
	keyPath := filepath.Join(c.KeyRoot, r.CaseID+".key")
	v, err := vault.Open(casePath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	data, err := v.ReadVerified("ios.import.json")
	var copy acquisition.Import
	if err != nil || json.Unmarshal(data, &copy) != nil || !copy.IOSUnlocked {
		t.Fatal("unlocked inventory missing", err)
	}
	found := false
	for _, file := range copy.Files {
		if strings.Contains(file.Path, "/") {
			raw, err := v.ReadVerified(file.Artifact)
			found = err == nil && string(raw) == message
		}
	}
	if !found {
		t.Fatal("decoded fixture member is missing")
	}
	for _, entry := range v.Entries {
		raw, err := v.ReadVerified(entry.Name)
		if err != nil || bytes.Contains(raw, []byte(password)) {
			t.Fatal("password was found in a case artifact or artifact verification failed", entry.Name, err)
		}
	}
	replayed, derivative, err := Reanalyze(ctx, c, casePath, keyPath)
	if err != nil || replayed == nil || !hasCheckStatus(replayed.Checks, "mvt", "PARTIAL") {
		t.Fatalf("verified plaintext copy could not be replayed without a password: %+v %v", replayed, err)
	}
	dest := filepath.Join(root, "restored")
	out, err := vault.RestoreBackup(ctx, derivative, filepath.Join(c.KeyRoot, replayed.CaseID+".key"), dest, true)
	restored, readErr := os.ReadFile(filepath.Join(dest, "original-backup.bin"))
	if err != nil || readErr != nil || out.Status != "COMPLETE" || !bytes.Equal(restored, archive.Bytes()) {
		t.Fatal("original encrypted ZIP changed after replay or recovery", out, err, readErr)
	}
	id := fmt.Sprintf("%x", sha1.Sum([]byte("HomeDomain-Library/fixture.txt")))
	if err := os.WriteFile(filepath.Join(source, id[:2], id), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	partial, partialPath, err := ImportIOSBackupWithPassword(ctx, c, source, true, []byte(password))
	if err != nil || partial == nil || !hasCheckStatus(partial.Checks, "ios-backup-decryption", "PARTIAL") ||
		!hasCheckStatus(partial.Checks, "mvt", "PARTIAL") {
		t.Fatalf("damaged member prevented other files from being analyzed: %+v %v", partial, err)
	}
	partialVault, err := vault.Open(partialPath, filepath.Join(c.KeyRoot, partial.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	data, err = partialVault.ReadVerified("ios.import.json")
	if err != nil || json.Unmarshal(data, &copy) != nil || copy.IOSUnlockCoverage == nil ||
		copy.IOSUnlockCoverage.Decoded != 1 || len(copy.IOSUnlockCoverage.Unreadable) != 1 ||
		copy.IOSUnlockCoverage.Unreadable[0] != id[:2]+"/"+id {
		t.Fatalf("damaged member coverage not recorded: %+v %v", copy.IOSUnlockCoverage, err)
	}
}
