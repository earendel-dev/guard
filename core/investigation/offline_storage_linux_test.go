//go:build linux

package investigation

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
	"golang.org/x/sys/unix"
)

func TestFinalizationENOSPCRetainsWorkingJournal(t *testing.T) {
	mount := os.Getenv("GUARD_TEST_EVIDENCE_TMPFS")
	if mount == "" {
		t.Skip("requires an isolated, bounded tmpfs for an ENOSPC check")
	}
	mount = filepath.Clean(mount)
	var storage unix.Statfs_t
	if err := unix.Statfs(mount, &storage); err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(mount) || storage.Type != unix.TMPFS_MAGIC || storage.Blocks == 0 || uint64(storage.Bsize)*storage.Blocks > 8<<20 {
		t.Fatal("requires a dedicated tmpfs no larger than 8 MiB")
	}
	if entries, err := os.ReadDir(mount); err != nil || len(entries) != 0 {
		t.Fatal("test tmpfs must be empty", err)
	}

	t.Run("owner-key", func(t *testing.T) {
		root, err := os.MkdirTemp(mount, "guard-owner-key-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.RemoveAll(root); err != nil {
				t.Error(err)
			}
		})
		if err := unix.Statfs(root, &storage); err != nil {
			t.Fatal(err)
		}
		filler := make([]byte, storage.Bavail*uint64(storage.Bsize))
		if err := os.WriteFile(filepath.Join(root, "space-reservation"), filler, 0600); err != nil {
			t.Fatal(err)
		}
		keys := filepath.Join(root, "keys")
		v, err := vault.New(filepath.Join(root, "cases"), keys)
		if v != nil || !errors.Is(err, unix.ENOSPC) {
			t.Fatal("expected key publication to fail at filesystem exhaustion", err)
		}
		if entries, err := os.ReadDir(keys); err != nil || len(entries) != 0 {
			t.Fatal("key directory contains a partial or final key file", entries, err)
		}
	})

	for _, tc := range []struct {
		name       string
		freeBlocks uint64
	}{
		{"report", 1},
		{"manifest", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := os.MkdirTemp(mount, "guard-evidence-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.RemoveAll(root); err != nil {
					t.Error(err)
				}
			})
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
			if err = log.Append("preservation", "synthetic original", "COMPLETED"); err != nil {
				t.Fatal(err)
			}
			if err = v.Put("original.bin", []byte("source evidence")); err != nil {
				t.Fatal(err)
			}
			if err = unix.Statfs(root, &storage); err != nil || storage.Bavail <= tc.freeBlocks {
				t.Fatal("could not measure the remaining blocks", err)
			}
			filler := make([]byte, (storage.Bavail-tc.freeBlocks)*uint64(storage.Bsize))
			if err = os.WriteFile(filepath.Join(root, "space-reservation"), filler, 0600); err != nil {
				t.Fatal(err)
			}
			r := &model.Report{Schema: 1, CaseID: v.ID}
			if err = finalizeCase(v, r, log, filepath.Join(v.Root, "audit.pending"), "session"); !errors.Is(err, unix.ENOSPC) {
				t.Fatal("expected actual filesystem exhaustion", err)
			}
			for _, name := range []string{"original.bin", "audit.jsonl"} {
				if _, err = v.ReadVerified(name); err != nil {
					t.Fatal("already committed evidence was lost", name, err)
				}
			}
			if _, err = v.ReadVerified("report.json"); (err == nil) != (tc.name == "manifest") {
				t.Fatal("storage failure occurred at the wrong stage", err)
			}
			if _, err = os.Lstat(filepath.Join(v.Root, "manifest.json")); !os.IsNotExist(err) {
				t.Fatal("storage exhaustion exposed an incomplete manifest", err)
			}
			inspection, err := vault.InspectPendingAudit(v.Root, filepath.Join(keys, v.ID+".key"))
			if err != nil || inspection.Complete || len(inspection.Events) != 2 {
				t.Fatal("authenticated journal was lost during ENOSPC", inspection, err)
			}
			if _, err = vault.Verify(v.Root); err == nil {
				t.Fatal("incomplete inventory was accepted")
			}
		})
	}
}
