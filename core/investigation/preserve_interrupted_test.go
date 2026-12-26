package investigation

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/earendel-dev/guard/core/vault"
)

func TestPreserveInterruptedCaseReencryptsAuthenticatedFiles(t *testing.T) {
	root := t.TempDir()
	config := Config{EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	source, err := vault.New(config.EvidenceRoot, config.KeyRoot)
	if err != nil {
		t.Fatal(err)
	}
	log, err := source.NewAuditLog()
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Append("capture", "fixture", "PARTIAL"); err != nil {
		log.Close()
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	const original = "original.apk"
	plain := []byte("private synthetic fixture")
	if err := source.Put(original, plain); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source.Root, "corrupt.bin.sealed"), make([]byte, 48), 0600); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(config.KeyRoot, source.ID+".key")
	before, err := os.ReadFile(filepath.Join(source.Root, "audit.pending"))
	if err != nil {
		t.Fatal(err)
	}
	if _, path, err := PreserveInterruptedCase(t.Context(), config, source.Root, key, false); err == nil || path != "" {
		t.Fatal("encrypted recovery ran without consent")
	}
	report, output, err := PreserveInterruptedCase(t.Context(), config, source.Root, key, true)
	if err != nil {
		t.Fatal(err)
	}
	if report.Conclusion != "INCONCLUSIVE" || report.Acquisition.Saved.Complete || report.Acquisition.Saved.PreservedFiles != 1 {
		t.Fatal("recovery incorrectly upgraded source or file coverage")
	}
	copy, err := vault.Open(output, filepath.Join(config.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := copy.ReadVerified("pending.recovery.json")
	var receipt vault.PendingEncryptedReceipt
	if err != nil || json.Unmarshal(raw, &receipt) != nil || len(receipt.Recovered) != 1 || len(receipt.Unreadable) != 1 || receipt.CaseID != source.ID || receipt.Complete {
		t.Fatalf("encrypted recovery receipt omitted source verification details: %+v (%v)", receipt, err)
	}
	data, err := copy.ReadVerified(receipt.Copies[original])
	if err != nil || !bytes.Equal(data, plain) {
		t.Fatal("the signed copy did not preserve exact data", err)
	}
	if _, err := os.Stat(filepath.Join(output, receipt.Copies[original])); !os.IsNotExist(err) {
		t.Fatal("plaintext appeared outside the vault")
	}
	after, err := os.ReadFile(filepath.Join(source.Root, "audit.pending"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("the original working journal changed", err)
	}
	if _, err := os.Stat(filepath.Join(source.Root, "manifest.json")); !os.IsNotExist(err) {
		t.Fatal("the original case was changed or finalized")
	}
}
