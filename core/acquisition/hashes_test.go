package acquisition

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/vault"
)

func TestStockAndroidQFHashesKeepOriginalsAndRejectMismatches(t *testing.T) {
	for _, test := range []struct{ name, mismatch string }{
		{name: "stock export"},
		{name: "changed source bytes", mismatch: "payload"},
		{name: "changed log prefix", mismatch: "log"},
		{name: "escaping path", mismatch: "path"},
		{name: "duplicate self entry", mismatch: "duplicate"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			v, err := vault.New(filepath.Join(root, "cases"), filepath.Join(root, "keys"))
			if err != nil {
				t.Fatal(err)
			}
			getprop := "[ro.product.model]: [Fixture]\n"
			logPrefix := "collecting\nhashing\n"
			log := logPrefix + "finished\n"
			path := "/capture/output/getprop.txt"
			hashes := fmt.Sprintf("%s,%x\n/capture/output/command.log,%x\n/capture/output/hashes.csv,%x\n",
				path, sha256.Sum256([]byte(getprop)), sha256.Sum256([]byte(logPrefix)), sha256.Sum256(nil))
			switch test.mismatch {
			case "payload":
				getprop += "changed"
			case "log":
				log = "modified\n" + log
			case "path":
				hashes = strings.Replace(hashes, path, "/capture/output/../getprop.txt", 1)
			case "duplicate":
				hashes += fmt.Sprintf("/capture/output/hashes.csv,%x\n", sha256.Sum256(nil))
			}
			var imported Import
			for file, data := range map[string]string{
				"acquisition.json": `{"androidqf_version":"1.8.3","storage_path":"/capture/output"}`,
				"getprop.txt":      getprop, "command.log": log, "hashes.csv": hashes,
			} {
				content := []byte(data)
				if err := v.Put(file, content); err != nil {
					t.Fatal(err)
				}
				imported.Files = append(imported.Files, ImportedFile{
					Path: "wrapped/" + file, Artifact: file, Size: int64(len(content)), SHA256: fmt.Sprintf("%x", sha256.Sum256(content)),
				})
			}
			err = verifySourceHashes(&imported, v)
			if test.mismatch != "" {
				if err == nil || imported.SourceIntegrity != "FAILED" {
					t.Fatal("invalid source was accepted", err, imported.SourceIntegrity)
				}
				return
			}
			if err != nil || imported.SourceIntegrity != "PARTIAL_HASH_COVERAGE" {
				t.Fatal("stock manifest should preserve partial coverage", err, imported.SourceIntegrity)
			}
			preserved, err := v.Read("command.log")
			if err != nil || string(preserved) != log {
				t.Fatal("the original complete log was changed", err)
			}
		})
	}
}
