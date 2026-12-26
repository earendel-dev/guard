package investigation

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/reporting"
	"github.com/earendel-dev/guard/core/vault"
)

func TestKilledCaseWriterRetainsPendingEvidence(t *testing.T) {
	const fixtureRoot = "GUARD_KILLED_CASE_TEST_ROOT"
	const fixtureStage = "GUARD_KILLED_CASE_TEST_STAGE"
	original := []byte{0, 5, 255}
	if root := os.Getenv(fixtureRoot); root != "" {
		v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
		if err != nil {
			t.Fatal(err)
		}
		log, err := v.NewAuditLog()
		if err != nil {
			t.Fatal(err)
		}
		if err = v.Put("original.bin", original); err != nil {
			t.Fatal(err)
		}
		if err = log.Append("preservation", "synthetic original", "COMPLETED"); err != nil {
			t.Fatal(err)
		}
		if os.Getenv(fixtureStage) == "after-signature" {
			prefix, err := os.ReadFile(filepath.Join(v.Root, "audit.pending"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "journal-prefix"), prefix, 0600); err != nil {
				t.Fatal(err)
			}
			if err = log.Append("session", v.ID, "INCONCLUSIVE"); err != nil {
				t.Fatal(err)
			}
			if err = log.Close(); err != nil {
				t.Fatal(err)
			}
			data, err := log.ReadVerified()
			if err != nil {
				t.Fatal(err)
			}
			if err = v.Put("audit.jsonl", data); err != nil {
				t.Fatal(err)
			}
			report := &model.Report{Schema: 1, CaseID: v.ID}
			report.Finalize()
			if err = reporting.WriteCase(v, report); err != nil {
				t.Fatal(err)
			}
			if _, err = v.Finalize(); err != nil {
				t.Fatal(err)
			}
		}
		if err = os.WriteFile(filepath.Join(root, "ready"), []byte(v.ID), 0600); err != nil {
			t.Fatal(err)
		}
		for {
			time.Sleep(time.Second)
		}
	}
	for _, stage := range []string{"before-signature", "after-signature"} {
		t.Run(stage, func(t *testing.T) {
			root := t.TempDir()
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, self, "-test.run=^TestKilledCaseWriterRetainsPendingEvidence$")
			child.Env = append(os.Environ(), fixtureRoot+"="+root, fixtureStage+"="+stage)
			if err = child.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
			var id []byte
			for len(id) != 32 {
				id, err = os.ReadFile(filepath.Join(root, "ready"))
				if ctx.Err() != nil || err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Fatal("child did not publish the test checkpoint", ctx.Err(), err)
				}
				if len(id) != 32 {
					time.Sleep(10 * time.Millisecond)
				}
			}
			if err = child.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err = child.Wait(); err == nil {
				t.Fatal("fixture did not stop abruptly")
			}
			path := filepath.Join(root, "cases", string(id))
			key := filepath.Join(root, "keys", string(id)+".key")
			audit, err := vault.InspectPendingAudit(path, key)
			eventCount := 1
			if stage == "after-signature" {
				eventCount = 2
			}
			if err != nil || audit.Complete || len(audit.Events) != eventCount || audit.Events[0].Kind != "preservation" {
				t.Fatal("pending audit lost after killed writer", audit, err)
			}
			if raw, err := os.ReadFile(filepath.Join(path, "original.bin.sealed")); err != nil || len(raw) <= len(original) || bytes.Equal(raw, original) {
				t.Fatal("encrypted original was not retained", err)
			}
			if _, _, err = vault.SignedCaseIdentity(path); (err == nil) != (stage == "after-signature") {
				t.Fatal("unexpected signed identity state", err)
			}
			if err = vault.Export(path, filepath.Join(root, "forbidden.zip")); err == nil {
				t.Fatal("unfinished case exported as complete")
			}
			destination := filepath.Join(root, "recovered-available")
			receipt, err := vault.RecoverPending(ctx, path, key, destination, true)
			if err != nil || receipt.Complete || receipt.Status != "UNFINALIZED" ||
				receipt.JournalSHA256 != audit.CiphertextSHA256 || len(receipt.Recovered) == 0 {
				t.Fatal("unexpected pending recovery", receipt, err)
			}
			got, err := os.ReadFile(filepath.Join(destination, "artifacts", "original.bin"))
			if err != nil || !bytes.Equal(got, original) {
				t.Fatal("recovered bytes differ from original", err)
			}
			archive := filepath.Join(root, "recovered-signed.zip")
			signed, err := vault.RecoverSignedArchive(ctx, path, key, archive)
			if stage == "before-signature" {
				if err == nil {
					t.Fatal("unsigned case was recoverable as a signed archive")
				}
				if _, err := os.Lstat(archive); !os.IsNotExist(err) {
					t.Fatal("unsigned case produced an output", err)
				}
				return
			}
			if err != nil || signed.CaseID != string(id) || signed.Artifacts != 3 || signed.JournalSHA256 != audit.CiphertextSHA256 {
				t.Fatal("unexpected signed recovery result", signed, err)
			}
			snapshot, err := zip.OpenReader(archive)
			if err != nil {
				t.Fatal(err)
			}
			defer snapshot.Close()
			unpacked := t.TempDir()
			for _, name := range []string{"original.bin.sealed", "report.json.sealed", "audit.jsonl.sealed", "manifest.json"} {
				source, err := os.ReadFile(filepath.Join(path, name))
				if err != nil {
					t.Fatal(err)
				}
				recovered, err := fs.ReadFile(&snapshot.Reader, name)
				if err != nil || !bytes.Equal(source, recovered) {
					t.Fatal("archive changed the signed file", name, err)
				}
				if err := os.WriteFile(filepath.Join(unpacked, name), recovered, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if len(snapshot.File) != 4 {
				t.Fatal("archive contains data outside the signed set")
			}
			if _, err := vault.Open(unpacked, key); err != nil {
				t.Fatal("recovered archive could not be opened with the original key", err)
			}
			after, err := vault.InspectPendingAudit(path, key)
			if err != nil || after.CiphertextSHA256 != audit.CiphertextSHA256 {
				t.Fatal("source journal was changed", err)
			}
			rejected := filepath.Join(root, "rejected.zip")
			refuse := func(key, target string) {
				t.Helper()
				if _, err := vault.RecoverSignedArchive(ctx, path, key, target); err == nil {
					t.Fatal("unsafe signed recovery succeeded")
				}
			}
			wrong, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
			if err != nil {
				t.Fatal(err)
			}
			refuse(filepath.Join(root, "keys", wrong.ID+".key"), rejected)
			refuse(key, archive)
			extra := filepath.Join(path, "unlisted")
			if err := os.WriteFile(extra, []byte("unlisted"), 0600); err != nil {
				t.Fatal(err)
			}
			refuse(key, rejected)
			if err := os.Remove(extra); err != nil {
				t.Fatal(err)
			}
			journalPath := filepath.Join(path, "audit.pending")
			wire, err := os.ReadFile(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			prefix, err := os.ReadFile(filepath.Join(root, "journal-prefix"))
			if err != nil || len(prefix) == 0 || len(prefix) >= len(wire) {
				t.Fatal("test journal must have a second frame", err)
			}
			for _, broken := range [][]byte{prefix, wire[:len(wire)-1]} {
				if err := os.WriteFile(journalPath, broken, 0600); err != nil {
					t.Fatal(err)
				}
				refuse(key, rejected)
			}
			if err := os.WriteFile(journalPath, wire, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(path, "original.bin.sealed")); err != nil {
				t.Fatal(err)
			}
			refuse(key, rejected)
			if _, err := os.Lstat(rejected); !os.IsNotExist(err) {
				t.Fatal("rejected recovery left an archive", err)
			}
		})
	}
}

func TestFailedCaseFinalizationRetainsInspectableJournal(t *testing.T) {
	for _, obstruction := range []string{"report.json.sealed", "manifest.json"} {
		t.Run(obstruction, func(t *testing.T) {
			root := t.TempDir()
			keys := filepath.Join(root, "keys")
			v, err := vault.New(filepath.Join(root, "cases"), keys)
			if err != nil {
				t.Fatal(err)
			}
			log, err := v.NewAuditLog()
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			if err = log.Append("preservation", "first artifact", "COMPLETED"); err != nil {
				t.Fatal(err)
			}
			original := []byte{0, 5, 255}
			if err = v.Put("original.bin", original); err != nil {
				t.Fatal(err)
			}
			blocker := filepath.Join(v.Root, obstruction)
			marker := []byte("existing bytes must be retained")
			if err = os.WriteFile(blocker, marker, 0600); err != nil {
				t.Fatal(err)
			}
			report := &model.Report{Schema: 1, CaseID: v.ID}
			if err = finalizeCase(v, report, log, filepath.Join(v.Root, "audit.pending"), "session"); err == nil {
				t.Fatal("finalization ignored an occupied destination")
			}
			inspection, err := vault.InspectPendingAudit(v.Root, filepath.Join(keys, v.ID+".key"))
			if err != nil || inspection.Complete || len(inspection.Events) != 2 || inspection.Events[0].Subject != "first artifact" {
				t.Fatalf("failed finalization lost the authenticated journal: %+v, %v", inspection, err)
			}
			got, err := v.ReadVerified("original.bin")
			if err != nil || !bytes.Equal(got, original) {
				t.Fatal("preserved evidence changed", err)
			}
			got, err = os.ReadFile(blocker)
			if err != nil || !bytes.Equal(got, marker) {
				t.Fatal("a pre-existing file was replaced", err)
			}
			if err = vault.Export(v.Root, filepath.Join(root, "forbidden.zip")); err == nil {
				t.Fatal("unfinished case exported as complete")
			}
		})
	}
}
