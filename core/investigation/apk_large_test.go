package investigation

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func TestAPKTransportAccountingAcrossFragments(t *testing.T) {
	payload := bytes.Repeat([]byte("fragment"), 400)
	footer := fmt.Sprintf("0+1 records in\n0+1 records out\n%d bytes copied, 0.1 s\n", len(payload))
	transport := append(bytes.Clone(payload), footer...)
	for _, cancelled := range []bool{false, true} {
		receipt := largeAPKReceipt{InitialBytes: 1000, InitialSHA256: fmt.Sprintf("%x", sha256.Sum256(payload[:1000])), InitialAtLimit: true}
		account := newAPKTransportAccounting(receipt.InitialBytes)
		for offset := 0; offset < len(transport); offset += 700 {
			account.accept(transport[offset:min(len(transport), offset+700)])
		}
		ctx, cancel := context.WithCancel(t.Context())
		if cancelled {
			cancel()
		}
		account.finish(ctx, &receipt)
		cancel()
		if receipt.TransportBytes != int64(len(transport)) || receipt.TransportSHA != fmt.Sprintf("%x", sha256.Sum256(transport)) {
			t.Fatal("a transport fragment was lost or miscounted")
		}
		if cancelled {
			if receipt.PayloadSHA256 != "" {
				t.Fatal("cancelled accounting established a complete payload")
			}
		} else if receipt.PayloadBytes != int64(len(payload)) || receipt.PayloadSHA256 != fmt.Sprintf("%x", sha256.Sum256(payload)) {
			t.Fatal("the fragmented input did not have the same exact payload")
		}
	}
}

func TestDeepAPKPreservesOversizedStream(t *testing.T) {
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	member, err := zw.CreateHeader(&zip.FileHeader{Name: "assets/inert.bin", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := member.Write(make([]byte, (35<<20)+137)); err != nil {
		t.Fatal(err)
	}
	dex, err := zw.Create("classes.dex")
	if err != nil {
		t.Fatal(err)
	}
	dexFixture := []byte("dex\n035\x00large fixture")
	if _, err := dex.Write(dexFixture); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(t.TempDir(), "large.apk")
	if err := os.WriteFile(fixture, archive.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := broker.Digest(self)
	if err != nil {
		t.Fatal(err)
	}
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprintf("changed=%t", changed), func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("GUARD_ADB_FIXTURE", "1")
			t.Setenv("GUARD_APK_LARGE_FIXTURE", fixture)
			if changed {
				t.Setenv("GUARD_APK_LARGE_FIXTURE_CHANGED", "1")
			}
			cfg := Config{ADB: self, ADBSHA256: digest, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
			if runtime := os.Getenv("GUARD_TEST_APKSIG_RUNTIME"); runtime != "" && !changed {
				hash := func(path string) string {
					t.Helper()
					value, err := broker.Digest(path)
					if err != nil {
						t.Fatal(err)
					}
					return value
				}
				worker, err := filepath.Abs("../../modules/apk_signatures/analyze.py")
				if err != nil {
					t.Fatal(err)
				}
				cfg.Python, err = filepath.EvalSymlinks("/usr/bin/python3")
				if err != nil {
					t.Fatal(err)
				}
				cfg.PythonSHA256 = hash(cfg.Python)
				cfg.PythonSandbox = &process.SandboxConfig{BubblewrapSHA256: hash("/usr/bin/bwrap"), PrlimitSHA256: hash("/usr/bin/prlimit")}
				cfg.APKSignatures = &modules.APKSignatureConfig{Script: worker, SHA256: hash(worker), CryptographyVersion: os.Getenv("GUARD_TEST_APKSIG_RUNTIME_VERSION"),
					Runtime: process.PythonRuntime{Archive: runtime, SHA256: hash(runtime)}}
			}
			report, err := New(cfg).RunDeep(t.Context(), "FIXTURE", true, true, true, false)
			if err != nil {
				t.Fatal(err)
			}
			opened, err := vault.Open(filepath.Join(cfg.EvidenceRoot, report.CaseID), filepath.Join(cfg.KeyRoot, report.CaseID+".key"))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := opened.ReadVerified("apk.large.0001.json")
			var receipt largeAPKReceipt
			if err != nil || json.Unmarshal(raw, &receipt) != nil || receipt.Complete == changed || len(receipt.Chunks) != 5 || receipt.TransportBytes <= int64(archive.Len()) {
				t.Fatal("wrong signed large APK receipt", receipt, err)
			}
			var bytesRead, payloadBytes int64
			transport, payload := sha256.New(), sha256.New()
			for _, name := range receipt.Chunks {
				data, err := opened.ReadVerified(name)
				if err != nil {
					t.Fatal(err)
				}
				transport.Write(data)
				n := min(int64(len(data)), int64(archive.Len())-payloadBytes)
				payload.Write(data[:n])
				payloadBytes += n
				bytesRead += int64(len(data))
			}
			if bytesRead != receipt.TransportBytes || fmt.Sprintf("%x", transport.Sum(nil)) != receipt.TransportSHA {
				t.Fatal("archived transport did not agree with its signed receipt")
			}
			if changed {
				if receipt.PayloadSHA256 != "" || !strings.Contains(receipt.Reason, "could not be matched") {
					t.Fatal("divergent retry was accepted as an original")
				}
			} else if receipt.PayloadSHA256 != fmt.Sprintf("%x", sha256.Sum256(archive.Bytes())) || receipt.PayloadSHA256 != fmt.Sprintf("%x", payload.Sum(nil)) {
				t.Fatal("the entire APK payload was not preserved byte-for-byte")
			}
			checkInventory := func(v *vault.Vault) {
				t.Helper()
				capture, err := readAPKCapture(v, "apk.inventory.json")
				if err != nil {
					t.Fatal(err)
				}
				if changed {
					if len(capture.Files) != 0 || capture.Complete {
						t.Fatal("a changed retry was eligible for analysis")
					}
					return
				}
				if !capture.Complete || len(capture.Files) != 2 || capture.Files[0].Large == nil ||
					capture.Files[0].SHA256 != receipt.PayloadSHA256 || capture.Files[1].Parent != capture.Files[0].Artifact {
					t.Fatal("verified large APK and its DEX were not linked")
				}
				data, err := v.ReadVerified(capture.Files[1].Artifact)
				if err != nil || !bytes.Equal(data, dexFixture) {
					t.Fatal("the exact DEX from the chunked APK was not available", err)
				}
				if cfg.APKSignatures != nil {
					var inv apkSignatureInventory
					signatures, err := v.ReadVerified(apkSignatureArtifact)
					if err != nil || json.Unmarshal(signatures, &inv) != nil || len(inv.Batches) != 1 || len(inv.Batches[0].Rows) != 1 {
						t.Fatal("large APK bytes did not reach the isolated signature worker", err)
					}
					row := inv.Batches[0].Rows[0]
					if row.Artifact != capture.Files[0].Artifact || row.SHA256 != receipt.PayloadSHA256 || row.Status != "NOT_PRESENT" {
						t.Fatalf("signature verification lost digest binding or misread the unsigned APK: %v", row)
					}
				}
			}
			checkInventory(opened)
			if changed {
				return
			}
			for range 2 {
				replayed, path, err := Reanalyze(t.Context(), cfg, opened.Root, filepath.Join(cfg.KeyRoot, opened.ID+".key"))
				if err != nil {
					t.Fatal(err)
				}
				opened, err = vault.Open(path, filepath.Join(cfg.KeyRoot, replayed.CaseID+".key"))
				if err != nil {
					t.Fatal(err)
				}
				checkInventory(opened)
			}
			if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
				t.Log("live capture and replay verified; saved AndroidQF imports require Linux amd64")
				return
			}
			checkSaved := func(v *vault.Vault) {
				t.Helper()
				data, err := v.ReadVerified("androidqf.import.json")
				var imported acquisition.Import
				if err != nil || json.Unmarshal(data, &imported) != nil || !imported.Complete || len(imported.Files) != 1 ||
					len(imported.Files[0].Chunks) != 5 || imported.Files[0].SHA256 != receipt.PayloadSHA256 || imported.TotalBytes != receipt.PayloadBytes {
					t.Fatal("saved APK did not retain the exact payload", err)
				}
				dex, err := v.ReadVerified("androidqf.dex.0000.000.dex")
				if err != nil || !bytes.Equal(dex, dexFixture) {
					t.Fatal("DEX from the saved APK was not preserved", err)
				}
				if cfg.APKSignatures != nil {
					signatures, err := v.ReadVerified(apkSignatureArtifact)
					var inv apkSignatureInventory
					if err != nil || json.Unmarshal(signatures, &inv) != nil || len(inv.Batches) != 1 || len(inv.Batches[0].Rows) != 1 ||
						inv.Batches[0].Rows[0].SHA256 != receipt.PayloadSHA256 || inv.Batches[0].Rows[0].Status != "NOT_PRESENT" {
						t.Fatal("saved APK did not pass the exact-byte verification profile", err)
					}
				}
			}
			saved, savedPath, err := ImportAndroidQF(t.Context(), cfg, filepath.Dir(fixture), true)
			if err != nil {
				t.Fatal(err)
			}
			savedKey := filepath.Join(cfg.KeyRoot, saved.CaseID+".key")
			savedCase, err := vault.Open(savedPath, savedKey)
			if err != nil {
				t.Fatal(err)
			}
			checkSaved(savedCase)
			savedReplay, savedReplayPath, err := Reanalyze(t.Context(), cfg, savedPath, savedKey)
			if err != nil {
				t.Fatal(err)
			}
			derivative, err := vault.Open(savedReplayPath, filepath.Join(cfg.KeyRoot, savedReplay.CaseID+".key"))
			if err != nil {
				t.Fatal(err)
			}
			checkSaved(derivative)
			var zipped bytes.Buffer
			zipWriter := zip.NewWriter(&zipped)
			entry, err := zipWriter.CreateHeader(&zip.FileHeader{Name: "apks/large.apk", Method: zip.Store})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := entry.Write(archive.Bytes()); err != nil {
				t.Fatal(err)
			}
			if err := zipWriter.Close(); err != nil {
				t.Fatal(err)
			}
			zipPath := filepath.Join(t.TempDir(), "capture.zip")
			if err := os.WriteFile(zipPath, zipped.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			zipReport, zipCasePath, err := ImportAndroidQF(t.Context(), cfg, zipPath, true)
			if err != nil {
				t.Fatal(err)
			}
			zipKey := filepath.Join(cfg.KeyRoot, zipReport.CaseID+".key")
			zipCase, err := vault.Open(zipCasePath, zipKey)
			if err != nil {
				t.Fatal(err)
			}
			checkSaved(zipCase)
			if zipReport.Acquisition.Saved.OriginalSHA256 != fmt.Sprintf("%x", sha256.Sum256(zipped.Bytes())) {
				t.Fatal("the AndroidQF original ZIP bytes were not bound to the report")
			}
			zipReplay, zipReplayPath, err := Reanalyze(t.Context(), cfg, zipCasePath, zipKey)
			if err != nil {
				t.Fatal(err)
			}
			zipDerivative, err := vault.Open(zipReplayPath, filepath.Join(cfg.KeyRoot, zipReplay.CaseID+".key"))
			if err != nil {
				t.Fatal(err)
			}
			checkSaved(zipDerivative)
		})
	}
}
