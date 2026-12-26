package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func TestSignerCoverageUsesAPKInventory(t *testing.T) {
	h := strings.Repeat("ab", 32)
	leaf := process.LegacyLeaf{SHA256: strings.Repeat("aa", 32), SHA1: strings.Repeat("bb", 20), MD5: strings.Repeat("cc", 16)}
	for _, tc := range []struct {
		name             string
		allowed, invalid bool
	}{
		{"verified", true, false},
		{"legacy", true, false},
		{"missing", false, false},
		{"unread", false, false},
		{"declaration", false, false},
		{"wrong", false, true},
		{"derived", false, true},
		{"skipped", false, false},
		{"missing-row", false, false},
		{"duplicate", false, false},
		{"reason", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := vault.New(t.TempDir(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			capture := &apkCapture{Complete: true, Files: []apkFile{{Artifact: "app.apk", SHA256: h}, {Artifact: "classes.dex", Parent: "app.apk", SHA256: strings.Repeat("cd", 32)}}}
			if tc.name == "missing-row" || tc.name == "duplicate" {
				second := capture.Files[0]
				if tc.name == "missing-row" {
					second.Artifact = "other.apk"
				}
				capture.Files = append(capture.Files, second)
			}
			in := iocInputs{fileHashes: apkHashes(capture), complete: false}
			in.bindAPKs(capturedAPKSignatureInputs(capture), tc.name != "unread")
			row := modules.APKSignatureResult{Artifact: "app.apk", SHA256: h, Status: "NOT_PRESENT", Reason: "NO_SIGNING_BLOCK"}
			inv := apkSignatureInventory{Schema: 1, LegacyRuntime: process.APKSignerManifestDigest()}
			switch tc.name {
			case "verified", "derived", "wrong", "unread", "skipped", "missing-row", "duplicate", "reason":
				row.Status, row.Reason = "VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH"
				row.V2Signers = []modules.APKV2Signer{{CertificateSHA256: leaf.SHA256, Algorithms: []uint16{0x0103}}}
				if tc.name == "wrong" {
					row.SHA256 = leaf.SHA256
				}
				if tc.name == "derived" {
					row.Artifact = "classes.dex"
					row.SHA256 = in.fileHashes[row.Artifact]
				}
				if tc.name == "skipped" {
					inv.Skipped = []modules.APKSignatureResult{{Status: "NOT_RUN"}}
				}
			case "legacy", "declaration":
				if tc.name == "declaration" {
					row.Reason = "JAR_DECLARES_V2_BLOCK_MISSING"
				}
				inv.Legacy = []legacySignature{{Leaves: []process.LegacyLeaf{leaf}, Artifact: row.Artifact, SHA256: h, Status: "VERIFIED_API_26"}}
			}
			inv.Batches = []apkSignatureBatch{{Rows: []modules.APKSignatureResult{row}}}
			raw, err := json.Marshal(inv)
			if err != nil {
				t.Fatal(err)
			}
			if err = v.Put(apkSignatureArtifact, raw); err != nil {
				t.Fatal(err)
			}
			r := &model.Report{Checks: []model.Check{{ID: "package-signatures", Status: "PARTIAL", Artifact: apkSignatureArtifact, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}}}
			if tc.name == "reason" {
				r.Checks[0].ReasonCode = "APK_V2_DECLARATION_MISMATCH"
			}
			signers, ok, err := verifiedIOCSigners(r, v, in)
			if ok != tc.allowed || (err != nil) != tc.invalid || ok && len(signers) != 1 {
				t.Fatalf("complete=%t leaves=%d err=%v", ok, len(signers), err)
			}
		})
	}
}

func TestHistoricalJARIsNeverAPrimaryOrMVTSigner(t *testing.T) {
	leaf := process.LegacyLeaf{SHA256: strings.Repeat("aa", 32), SHA1: strings.Repeat("bb", 20), MD5: strings.Repeat("cc", 16)}
	const name = "sample.apk"
	hash := strings.Repeat("14", 32)
	for _, tc := range []string{"verified", "failed", "wrong-sdk", "missing-digests", "missing-reason", "unexpected-primary", "mismatched-file", "duplicate", "bad-digest", "missing-runtime", "wrong-runtime", "unbound"} {
		t.Run(tc, func(t *testing.T) {
			v, err := vault.New(t.TempDir(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			in := iocInputs{fileHashes: map[string]string{name: hash}, apksPreserved: true}
			row := modules.APKSignatureResult{Artifact: name, SHA256: hash, Status: "NOT_PRESENT", Reason: "JAR_DECLARES_V2_BLOCK_MISSING"}
			jar := &historicalJAR{Status: "VERIFIED_API_23", Leaves: []process.LegacyLeaf{leaf}}
			old := legacySignature{Artifact: name, SHA256: hash, Status: "NOT_VERIFIED", Historical: jar}
			manifest := process.APKSignerManifestDigest()
			switch tc {
			case "failed":
				jar.Status = "NOT_VERIFIED"
				jar.Leaves = nil
			case "wrong-sdk":
				jar.Status = "VERIFIED_API_26"
			case "missing-digests":
				jar.Leaves = nil
			case "missing-reason":
				row.Reason = "NO_SIGNING_BLOCK"
			case "unexpected-primary":
				old.Status = "VERIFIED_API_26"
				old.Leaves = []process.LegacyLeaf{leaf}
			case "mismatched-file":
				old.SHA256 = leaf.SHA256
			case "duplicate":
				jar.Leaves = append(jar.Leaves, leaf)
			case "bad-digest":
				jar.Leaves[0].MD5 = "bad"
			case "missing-runtime":
				manifest = ""
			case "wrong-runtime":
				manifest = strings.Repeat("ff", 32)
			case "unbound":
				old.Artifact = "other.apk"
				in.fileHashes[old.Artifact] = hash
			}
			inv := apkSignatureInventory{Schema: 1, LegacyRuntime: manifest, Legacy: []legacySignature{old}, Batches: []apkSignatureBatch{{Rows: []modules.APKSignatureResult{row}}}}
			raw, err := json.Marshal(inv)
			if err != nil {
				t.Fatal(err)
			}
			if err = v.Put(apkSignatureArtifact, raw); err != nil {
				t.Fatal(err)
			}
			r := &model.Report{Checks: []model.Check{{ID: "package-signatures", Status: "PARTIAL", Artifact: apkSignatureArtifact, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}}}
			var older []modules.IOCSigner
			primary, complete, err := readIOCSigners(r, v, in, &older)
			valid := tc == "verified" || tc == "failed"
			if (err == nil) != valid || complete || len(primary) != 0 || len(older) != 0 && tc != "verified" {
				t.Fatalf("primary %d complete %v contextual %d err %v", len(primary), complete, len(older), err)
			}
			if tc == "verified" && (len(older) != 1 || older[0].Artifact != name || older[0].SHA256 != leaf.SHA256) {
				t.Fatal("missing contextual certificate")
			}
			if mv, ok, e := verifiedIOCSigners(r, v, in); len(mv) != 0 || ok || (e == nil) != valid {
				t.Fatal("unexpected MVT identity")
			}
		})
	}
}
