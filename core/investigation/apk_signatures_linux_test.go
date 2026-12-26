//go:build linux && amd64

package investigation

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func TestWholeAPKSignatureSnapshotAbove128MiB(t *testing.T) {
	runtime := os.Getenv("GUARD_TEST_APKSIG_RUNTIME")
	if runtime == "" {
		t.Skip("reviewed APK verifier dependency archive required")
	}
	path := filepath.Join(t.TempDir(), "large.apk")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	zipOutput := zip.NewWriter(file)
	sizeMiB := 129
	if os.Getenv("GUARD_REQUIRE_APK_VIEW") == "1" {
		sizeMiB = 260
		for i := range 9024 {
			if _, err := zipOutput.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("assets/pad-%04d", i), Method: zip.Store}); err != nil {
				t.Fatal(err)
			}
		}
	}
	member, err := zipOutput.CreateHeader(&zip.FileHeader{Name: "assets/inert.bin", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	block := make([]byte, 1<<20)
	for range sizeMiB {
		if _, err := member.Write(block); err != nil {
			t.Fatal(err)
		}
	}
	stamp, err := zipOutput.CreateHeader(&zip.FileHeader{Name: "stamp-cert-sha256", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stamp.Write(block[:32]); err != nil {
		t.Fatal(err)
	}
	if err := zipOutput.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	payloadHash := sha256.New()
	if _, err := io.Copy(payloadHash, io.NewSectionReader(file, 0, info.Size())); err != nil {
		t.Fatal(err)
	}
	payloadDigest := fmt.Sprintf("%x", payloadHash.Sum(nil))
	digest := func(path string) string {
		t.Helper()
		value, err := integrity.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	python, err := filepath.EvalSymlinks("/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	worker, err := filepath.Abs("../../modules/apk_signatures/analyze.py")
	if err != nil {
		t.Fatal(err)
	}
	profile := &process.SandboxConfig{BubblewrapSHA256: digest("/usr/bin/bwrap"), PrlimitSHA256: digest("/usr/bin/prlimit")}
	config := modules.APKSignatureConfig{Script: worker, SHA256: digest(worker), CryptographyVersion: os.Getenv("GUARD_TEST_APKSIG_RUNTIME_VERSION"),
		Runtime: process.PythonRuntime{Archive: runtime, SHA256: digest(runtime)}}
	for _, view := range []bool{false, true} {
		if !view && info.Size() > process.MaxMemoryAPKBytes {
			continue
		}
		t.Run(fmt.Sprintf("virtual_file_%t", view), func(t *testing.T) {
			var snapshot *process.EvidenceArchive
			var err error
			if view {
				snapshot, err = process.NewWholeAPKFile(t.Context(), info.Size(), payloadDigest, file, func() {})
				if err != nil && os.Getenv("GUARD_REQUIRE_APK_VIEW") != "1" {
					t.Skip("read-only APK filesystem unavailable")
				}
			} else {
				snapshot, err = process.NewWholeAPKSnapshot(t.Context(), info.Size(), func(w io.Writer) error {
					_, err := io.Copy(w, file)
					return err
				})
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := snapshot.Close(); err != nil {
					t.Error(err)
				}
			}()
			rows, err := modules.RunAPKSignatures(t.Context(), python, digest(python), config, profile, map[string]string{"large.apk": snapshot.SHA256()}, snapshot)
			if err != nil {
				if failure, ok := err.(*modules.ExecutionError); ok {
					t.Logf("synthetic fixture diagnostics: %s", failure.Output)
				}
				t.Fatal(err)
			}
			if len(rows) != 1 || rows[0].SHA256 != snapshot.SHA256() || rows[0].Status != "NOT_PRESENT" {
				t.Fatalf("incorrect whole APK result: %+v", rows)
			}
			if rows[0].SourceStamp == nil || rows[0].SourceStamp.Reason != "STAMP_BLOCK_MISSING" {
				t.Fatalf("source stamp marker after 128 MiB was not read: %+v", rows[0].SourceStamp)
			}
		})
	}
}

// Pinned fixtures from AOSP apksig commit 184702d9d18877edf9e5296c4e191cf0aa2b5fbb.
func TestActualAPKSignatureImportAndReplay(t *testing.T) {
	fixtureRoot := os.Getenv("GUARD_TEST_APKSIG_FIXTURES")
	runtime := os.Getenv("GUARD_TEST_APKSIG_RUNTIME")
	if fixtureRoot == "" || runtime == "" {
		if os.Getenv("GUARD_REQUIRE_APKSIG") == "1" {
			t.Fatal("pinned AOSP APK vectors and runtime are required")
		}
		t.Skip("pinned AOSP APK vectors and runtime required")
	}
	const rsa = "fb5dbd3c669af9fc236c6991e6387b7f11ff0590997f22d0f5c74ff40e04fca8"
	const ec = "6a8b96e278e58f62cfe3584022cec1d0527fcb85a9e5d2e1694eb0405be5b599"
	const dsa = "97cce0bab292c2d5afb9de90e1810b41a5d25c006a10d10982896aa12ab35a9e"
	const successor = "681b0e56a796350c08647352a4db800cc44b2adc8f4c72fa350bd05d4d50264d"
	type expected struct {
		status, reason string
		certificates   []string
		higher         []string
	}
	fixtures := []struct {
		name, digest string
		want         expected
	}{
		{"v2-only-with-rsa-pkcs1-sha256-2048.apk", "b11e85df088c3474b2d0f266f1a4863744162fc44b4b53a87d3432f03dce25c6", expected{"VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH", []string{rsa}, nil}},
		{"v2-only-with-rsa-pss-sha256-2048.apk", "65e21addea2f6b6c669d66caceae86af0c4ace3c8375e9b33a60a73f5508c1c4", expected{"VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH", []string{rsa}, nil}},
		{"v2-only-with-ecdsa-sha256-p256.apk", "f2b3533c9a7b2f50253730052b0b1cad431f010bda7ad6e20febf777594e31a1", expected{"VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH", []string{ec}, nil}},
		{"v2-only-with-dsa-sha256-2048.apk", "76ef80372b2533d606d509e0930a107eb1ca6a69ba045aa422af5549a00af229", expected{"VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH", []string{dsa}, nil}},
		{"v2-only-two-signers.apk", "eb00014677b22cceaa019e4d5a240ee7897664ef6e08993a5881084ce9e27261", expected{"VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH", []string{rsa, ec}, nil}},
		{"v2-only-with-rsa-pkcs1-sha256-2048-sig-does-not-verify.apk", "ae2f6bf5ae1cf510cc871f0e81bf8577c986362717e91d3bccb63d642760d02e", expected{"INVALID", "SIGNATURE_MISMATCH", nil, nil}},
		{"v2-only-with-ecdsa-sha256-p256-digest-mismatch.apk", "b410ae8b13ca44971937f23a8cff836db03861e1663fe5bb5a3bd19f6f29d354", expected{"INVALID", "APK_CONTENT_DIGEST_MISMATCH", nil, nil}},
		{"v2-only-cert-and-public-key-mismatch.apk", "dc3aae6b417a37fa4adcc4414a09d3023fdaee7655bcb876bae0b4c793aa76e5", expected{"INVALID", "SIGNING_CERTIFICATE_KEY_MISMATCH", nil, nil}},
		{"v2-only-apk-sig-block-size-mismatch.apk", "04c8290687554d74b479f6a609306c999fd0011ffd38e3d96d102ca6eae4b304", expected{"INVALID", "SIGNING_BLOCK_SIZE_MISMATCH", nil, nil}},
		{"v2-only-with-ignorable-unsupported-sig-algs.apk", "1df91027c7557efd27b8da0bfa452b058869fdc1e1461136be0abfc0cef456ca", expected{"UNSUPPORTED", "UNREVIEWED_SIGNATURE_ALGORITHM", nil, nil}},
		{"golden-aligned-v1-out.apk", "b9513e617253cc5864bccd731adeae270861e690a8dae86c15b1ee2aa3f867f4", expected{"NOT_PRESENT", "V2_BLOCK_NOT_PRESENT", nil, nil}},
		{"golden-aligned-v2v3-lineage-out.apk", "7a0a34ab0c891245d5fc195490962d89301290ab3bbb7e542369b3cde4521f40", expected{"VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH", []string{rsa}, []string{"v3"}}},
		{"golden-aligned-v3-lineage-out.apk", "e2f5131444fdefb60614ae48c5cd0092ccddd7eceb75b13a349045c9acad8632", expected{"NOT_PRESENT", "V2_BLOCK_NOT_PRESENT", nil, []string{"v3"}}},
		{"v3-only-with-ecdsa-sha256-p256.apk", "dc42c4d7221e6c56562f3393b67fd10abed35c232e14688744ba5054b1f83a61", expected{"NOT_PRESENT", "V2_BLOCK_NOT_PRESENT", nil, []string{"v3"}}},
		{"v3-only-with-dsa-sha256-3072-digest-mismatch.apk", "6f3730cb271f5519f1a910befa3e53d556243c96cd94a922c7f55d23d18adc3a", expected{"NOT_PRESENT", "V2_BLOCK_NOT_PRESENT", nil, []string{"v3"}}},
		{"v31-block-stripped-v3-attr-value-33.apk", "111090e77fd28e61cf6caa3f8a165fbf5cc7cbf0408621eda9e061d8a18e3331", expected{"VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH", []string{rsa}, []string{"v3"}}},
		{"v31-rsa-2048_2-tgt-33-1-tgt-28.apk", "a40f823ac90d7ff366157923c689fc0eb14956354af647644b3148fc1ca3fe70", expected{"VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH", []string{rsa}, []string{"v3", "v3.1"}}},
		{"v31-rsa-2048_2-tgt-34-1-tgt-28.apk", "5d6554386a76c453499b6bb6e3a4b183eb5098f89058fedbec101c39588edc6b", expected{"VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH", []string{rsa}, []string{"v3", "v3.1"}}},
		{"v31-rsa-2048_2-tgt-10000-dev-release.apk", "e9c2fbf63c9d362ca8a1bbcddb0efb40728a2a588fbf60a4e615d6c4bc75697e", expected{"VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH", []string{rsa}, []string{"v3", "v3.1"}}},
		{"v3-rsa-2048_2-tgt-dev-release.apk", "c482a68c316fe4b01ded141642bc5e397b170a6fef63437a276a835b5fe00d0d", expected{"VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH", []string{rsa}, []string{"v3"}}},
		{"v31-tgt-33-no-v3-attr.apk", "be7f11c1dab5f8eede79a779f2950848f0aef89f7f8396ee9943de50c92b2c97", expected{"VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH", []string{rsa}, []string{"v3", "v3.1"}}},
		{"v31-tgt-34-v3-attr-value-33.apk", "0a57a59571d835c0fdbd768e9a1ea5e327a48f467a4c15d77e13afe642c634fe", expected{"VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH", []string{rsa}, []string{"v3", "v3.1"}}},
		{"v31-tgt-33-no-v3-block.apk", "2eb9627c2fea5e72c8c7f033ff73292a738b5da37f7137c989cea949115a4849", expected{"INVALID", "ADVERTISED_V3_BLOCK_MISSING", nil, []string{"v3.1"}}},
		{"v31-2elem-lineage-incorrect-digest.apk", "106005d2ccd13fd3bab80dded8ea7cadeafcea2747241e69ecbc04936660d5b4", expected{"VERIFIED", "V2_SIGNATURES_AND_CONTENT_MATCH", []string{rsa}, []string{"v3", "v3.1"}}},
	}
	type v3Expected struct {
		status, reason string
		certificate    string
		minSDK, maxSDK uint32
		lineage        []string
	}
	v3ByName := map[string]v3Expected{
		"golden-aligned-v2v3-lineage-out.apk":              {"VERIFIED", "V3_SIGNATURES_AND_CONTENT_MATCH", successor, 28, 2147483647, []string{rsa, successor}},
		"golden-aligned-v3-lineage-out.apk":                {"VERIFIED", "V3_SIGNATURES_AND_CONTENT_MATCH", successor, 28, 2147483647, []string{rsa, successor}},
		"v3-only-with-ecdsa-sha256-p256.apk":               {"VERIFIED", "V3_SIGNATURES_AND_CONTENT_MATCH", ec, 24, 2147483647, nil},
		"v3-only-with-dsa-sha256-3072-digest-mismatch.apk": {"INVALID", "APK_CONTENT_DIGEST_MISMATCH", "", 0, 0, nil},
		"v31-block-stripped-v3-attr-value-33.apk":          {"INVALID", "ADVERTISED_V31_BLOCK_MISSING", "", 0, 0, nil},
		"v31-rsa-2048_2-tgt-33-1-tgt-28.apk":               {"VERIFIED", "V3_SIGNATURES_AND_CONTENT_MATCH", rsa, 24, 32, nil},
		"v31-rsa-2048_2-tgt-34-1-tgt-28.apk":               {"VERIFIED", "V3_SIGNATURES_AND_CONTENT_MATCH", rsa, 24, 33, nil},
		"v31-rsa-2048_2-tgt-10000-dev-release.apk":         {"VERIFIED", "V3_SIGNATURES_AND_CONTENT_MATCH", rsa, 24, 10000, nil},
		"v3-rsa-2048_2-tgt-dev-release.apk":                {"UNSUPPORTED", "DEVELOPMENT_RELEASE_ROTATION", "", 0, 0, nil},
		"v31-tgt-33-no-v3-attr.apk":                        {"VERIFIED", "V3_SIGNATURES_AND_CONTENT_MATCH", rsa, 24, 32, nil},
		"v31-tgt-34-v3-attr-value-33.apk":                  {"VERIFIED", "V3_SIGNATURES_AND_CONTENT_MATCH", rsa, 24, 33, nil},
		"v31-2elem-lineage-incorrect-digest.apk":           {"INVALID", "APK_CONTENT_DIGEST_MISMATCH", "", 0, 0, nil},
	}
	type rotationExpected struct {
		block                  v3Expected
		rotationStatus, reason string
	}
	v31ByName := map[string]rotationExpected{
		"v31-rsa-2048_2-tgt-33-1-tgt-28.apk":       {v3Expected{"VERIFIED", "V31_SIGNATURES_AND_CONTENT_MATCH", successor, 32, 2147483647, []string{rsa, successor}}, "VERIFIED", "V31_DEVELOPMENT_TARGET_AND_LINEAGE_MATCH"},
		"v31-rsa-2048_2-tgt-34-1-tgt-28.apk":       {v3Expected{"VERIFIED", "V31_SIGNATURES_AND_CONTENT_MATCH", successor, 34, 2147483647, []string{rsa, successor}}, "VERIFIED", "V31_SDK_TARGET_AND_LINEAGE_MATCH"},
		"v31-rsa-2048_2-tgt-10000-dev-release.apk": {v3Expected{"VERIFIED", "V31_SIGNATURES_AND_CONTENT_MATCH", successor, 10000, 2147483647, []string{rsa, successor}}, "VERIFIED", "V31_DEVELOPMENT_TARGET_AND_LINEAGE_MATCH"},
		"v31-tgt-33-no-v3-attr.apk":                {v3Expected{"VERIFIED", "V31_SIGNATURES_AND_CONTENT_MATCH", successor, 33, 2147483647, []string{rsa, successor}}, "UNSUPPORTED", "V31_SIGNED_TARGET_MISSING"},
		"v31-tgt-34-v3-attr-value-33.apk":          {v3Expected{"VERIFIED", "V31_SIGNATURES_AND_CONTENT_MATCH", successor, 34, 2147483647, []string{rsa, successor}}, "INVALID", "V31_SIGNED_TARGET_MISMATCH"},
		"v31-tgt-33-no-v3-block.apk":               {v3Expected{"VERIFIED", "V31_SIGNATURES_AND_CONTENT_MATCH", successor, 33, 2147483647, []string{rsa, successor}}, "INVALID", "V31_BLOCK_WITHOUT_V3"},
		"v31-2elem-lineage-incorrect-digest.apk":   {v3Expected{"INVALID", "APK_CONTENT_DIGEST_MISMATCH", "", 0, 0, nil}, "INVALID", "V3_OR_V31_BLOCK_INVALID"},
	}
	root := t.TempDir()
	capture := filepath.Join(root, "androidqf")
	if err := os.Mkdir(capture, 0700); err != nil {
		t.Fatal(err)
	}
	expectedByDigest := map[string]expected{}
	v3ByDigest := map[string]v3Expected{}
	v31ByDigest := map[string]rotationExpected{}
	for _, fixture := range fixtures {
		data, err := os.ReadFile(filepath.Join(fixtureRoot, fixture.name))
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != fixture.digest {
			t.Fatalf("AOSP vector verification failed for %s: %v", fixture.name, err)
		}
		if err = os.WriteFile(filepath.Join(capture, fixture.name), data, 0600); err != nil {
			t.Fatal(err)
		}
		expectedByDigest[fixture.digest] = fixture.want
		if item, ok := v3ByName[fixture.name]; ok {
			v3ByDigest[fixture.digest] = item
		}
		if item, ok := v31ByName[fixture.name]; ok {
			v31ByDigest[fixture.digest] = item
		}
	}
	writeQFSignerFixture(t, capture, map[string]string{"rsa": rsa, "ec": ec, "successor": successor})
	hash := func(path string) string {
		value, err := integrity.Digest(path)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	python, err := filepath.EvalSymlinks("/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs("../../modules/apk_signatures/analyze.py")
	if err != nil {
		t.Fatal(err)
	}
	config := Config{
		Python: python, PythonSHA256: hash(python),
		APKSignatures: &modules.APKSignatureConfig{
			Script: script, SHA256: hash(script), Runtime: process.PythonRuntime{Archive: runtime, SHA256: hash(runtime)},
			CryptographyVersion: os.Getenv("GUARD_TEST_APKSIG_RUNTIME_VERSION"),
		},
		PythonSandbox: &process.SandboxConfig{BubblewrapSHA256: hash("/usr/bin/bwrap"), PrlimitSHA256: hash("/usr/bin/prlimit")},
		EvidenceRoot:  filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"),
	}
	t.Run("API 23 certificate match stays contextual on import and replay", func(t *testing.T) {
		cfg := config
		cfg.APKSignerRoot = os.Getenv("GUARD_TEST_APKSIGNER_ROOT")
		if cfg.APKSignerRoot == "" {
			t.Skip("requires pinned apksigner and Java")
		}
		dir := filepath.Join(root, "historical-jar")
		if err := os.MkdirAll(filepath.Join(dir, "apks"), 0700); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(fixtureRoot, "v2-stripped.apk"))
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != "96c72698d495c033d3576ade17079890ba92350c0f52ea7a4923ce4f39310e20" {
			t.Fatal("missing or modified AOSP stripped v2 fixture")
		}
		var leaves []process.LegacyLeaf
		if got := process.APKV1Historical(t.Context(), *cfg.PythonSandbox, cfg.APKSignerRoot, data, &leaves); got != "VERIFIED_API_23" || len(leaves) != 1 {
			t.Fatal("missing historical fixture signer", got)
		}
		if err = os.WriteFile(filepath.Join(dir, "apks", "legacy.apk"), data, 0600); err != nil {
			t.Fatal(err)
		}
		cfg.IOC = syntheticIOCWithBundle(t, filepath.Join(root, "historical-ioc"), json.RawMessage(fmt.Sprintf(`{"type":"bundle","objects":[{"type":"indicator","id":"historical","pattern":"[app:cert.sha256 = '%s']"},{"type":"indicator","id":"same-file","pattern":"[file:hashes.sha256 = '%x']"}]}`, leaves[0].SHA256, sha256.Sum256(data))))
		first, path, err := ImportAndroidQF(t.Context(), cfg, dir, true)
		if err != nil {
			t.Fatal(err)
		}
		again, _, err := Reanalyze(t.Context(), cfg, path, filepath.Join(cfg.KeyRoot, first.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range []*model.Report{first, again} {
			var coverage *model.IOCCoverage
			for _, check := range r.Checks {
				if check.ID == "androidqf-apk-dex-ioc" {
					coverage = check.IOC
				}
			}
			if coverage == nil || coverage.Incomplete != 1 || coverage.Historical == nil || *coverage.Historical != (model.HistoricalJARCoverage{APKs: 1, Patterns: 1, Matches: 1}) {
				t.Fatalf("scope %+v", coverage)
			}
			primary, historical := 0, 0
			for _, f := range r.Findings {
				if f.Assessment == nil {
					continue
				}
				switch f.Assessment.AnalysisArtifact {
				case "androidqf.ioc.analysis.json":
					if strings.Contains(f.Detail, leaves[0].SHA256) {
						t.Fatal("historical signer became primary")
					}
					primary++
				case "androidqf.ioc.jar23.json":
					if f.Assessment.Match != "CONTEXTUAL" || f.Assessment.Classification != model.UncorroboratedAnomaly || f.Assessment.ArtifactSHA256 == "" || !strings.Contains(f.Detail, leaves[0].SHA256) {
						t.Fatal("unbound or overstated historical citation")
					}
					historical++
				}
			}
			if primary != 1 || historical != 1 {
				t.Fatalf("primary %d historical %d", primary, historical)
			}
		}
	})
	t.Run("signed certificate indicators", func(t *testing.T) {
		dir := filepath.Join(root, "signer-input")
		if err := os.MkdirAll(filepath.Join(dir, "apks"), 0700); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(fixtureRoot, "golden-rsa-verity-out.apk"))
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != "eb11cff7612213b97ec2a98ca1010adcc1470af20c268c66390f7cd6a585388e" {
			t.Fatal("AOSP verity fixture missing or modified")
		}
		if err = os.WriteFile(filepath.Join(dir, "apks", "control.apk"), data, 0600); err != nil {
			t.Fatal(err)
		}
		cfg := config
		// Independently checked with AOSP apksigner verify --print-certs.
		const rsaSHA1 = "0aa07c0f297b4ae834dc85a17eea8c2cf9380ff7"
		cfg.IOC = syntheticIOCWithBundle(t, filepath.Join(root, "signed-signers"), json.RawMessage(fmt.Sprintf(`{"type":"bundle","objects":[{"type":"indicator","id":"positive","pattern":"[app:cert.sha256 = '%s']"},{"type":"indicator","id":"negative","pattern":"[app:cert.sha256 = '%s']"},{"type":"indicator","id":"legacy","pattern":"[app:cert.sha1 = '%s']"}]}`, rsa, ec, rsaSHA1)))
		first, path, err := ImportAndroidQF(t.Context(), cfg, dir, true)
		if err != nil {
			t.Fatal(err)
		}
		again, _, err := Reanalyze(t.Context(), cfg, path, filepath.Join(cfg.KeyRoot, first.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		for _, report := range []*model.Report{first, again} {
			found, legacy := 0, 0
			for _, f := range report.Findings {
				if f.Assessment != nil && f.Assessment.AnalysisArtifact == "androidqf.ioc.analysis.json" {
					if strings.Contains(f.Detail, rsaSHA1) {
						if f.Assessment.Match != "CONTEXTUAL" || f.Assessment.Classification != model.UncorroboratedAnomaly || f.Assessment.ArtifactSHA256 == "" || !strings.Contains(f.Assessment.ConfidenceRationale, "SHA-1") {
							t.Fatal("legacy match is only contextual", f)
						}
						legacy++
						continue
					}
					if f.Assessment.Match != "EXACT" || f.Assessment.ArtifactSHA256 == "" || !strings.Contains(f.Detail, rsa) {
						t.Fatal("unbound or wrong signer", f)
					}
					found++
				}
			}
			if found != 1 || legacy != 1 {
				for _, c := range report.Checks {
					if c.ID == "androidqf-apk-dex-ioc" || c.ID == "androidqf-apk-signatures" {
						t.Log(c.Status, c.Reason)
					}
				}
				t.Fatal("expected one SHA-256 match and one contextual SHA-1 reference", found, legacy)
			}
		}
	})
	t.Run("captured package attribution", func(t *testing.T) {
		const authenticatedPackage = "android.appsecurity.cts.tinyapp"
		claims := []struct {
			fixture int
			pkg     string
			status  string
		}{{0, authenticatedPackage, "AGREES"}, {0, "org.guard.otherpackage", "DIFFERS"}, {5, authenticatedPackage, "UNASSESSED"}}
		original, err := vault.New(config.EvidenceRoot, config.KeyRoot)
		if err != nil {
			t.Fatal(err)
		}
		log, err := original.NewAuditLog()
		if err != nil {
			t.Fatal(err)
		}
		defer log.Close()
		capture := apkCapture{Schema: 1, Complete: true}
		for i, claim := range claims {
			fixture := fixtures[claim.fixture]
			data, err := os.ReadFile(filepath.Join(fixtureRoot, fixture.name))
			if err != nil {
				t.Fatal(err)
			}
			artifact := fmt.Sprintf("claim.%04d.apk", i)
			if err = original.Put(artifact, data); err != nil {
				t.Fatal(err)
			}
			capture.Files = append(capture.Files, apkFile{Artifact: artifact, SHA256: fixture.digest, Package: claim.pkg, Size: len(data)})
		}
		captureJSON, err := json.Marshal(capture)
		if err != nil {
			t.Fatal(err)
		}
		if err = original.Put("apk.inventory.json", captureJSON); err != nil {
			t.Fatal(err)
		}
		report := &model.Report{Schema: 1, CaseID: original.ID}
		if err = analyzeAPKSignatures(t.Context(), config, report, original, log, "package-signatures", capturedAPKSignatureInputs(&capture), true); err != nil {
			t.Fatal(err)
		}
		if err = finalizeCase(original, report, log, filepath.Join(original.Root, "audit.pending"), "synthetic-captured-apks"); err != nil {
			t.Fatal(err)
		}
		verifyAttribution := func(casePath string, report *model.Report) {
			t.Helper()
			v, err := vault.Open(casePath, filepath.Join(config.KeyRoot, report.CaseID+".key"))
			if err != nil {
				t.Fatal(err)
			}
			data, err := v.ReadVerified(apkSignatureArtifact)
			var index apkSignatureInventory
			if err != nil || json.Unmarshal(data, &index) != nil || len(index.Attribution) != len(claims) {
				t.Fatalf("missing verified package attribution: %v", err)
			}
			for i, row := range index.Attribution {
				if row.Status != claims[i].status || row.ReportedPackage != claims[i].pkg || row.SHA256 != fixtures[claims[i].fixture].digest {
					t.Fatalf("unexpected attribution: %+v", row)
				}
				if (i < 2 && (row.ManifestPackage != authenticatedPackage || row.ManifestSHA256 == "")) ||
					(i == 2 && (row.ManifestPackage != "" || row.ManifestSHA256 != "")) {
					t.Fatalf("incorrect authenticated identity scope: %+v", row)
				}
				preserved, err := v.ReadVerified(row.Artifact)
				if err != nil || fmt.Sprintf("%x", sha256.Sum256(preserved)) != row.SHA256 {
					t.Fatal("attribution detached from original APK bytes", err)
				}
			}
			for _, check := range report.Checks {
				if check.ID == "apk-manifest-attribution" && check.Status == "INCONCLUSIVE" &&
					check.Artifact == apkSignatureArtifact && check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(data)) && len(report.Findings) == 0 {
					return
				}
			}
			t.Fatal("package discrepancy is missing or promoted to a finding")
		}
		verifyAttribution(original.Root, report)
		replayed, replayPath, err := Reanalyze(t.Context(), config, original.Root, filepath.Join(config.KeyRoot, original.ID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		verifyAttribution(replayPath, replayed)
	})
	checkBlock := func(block *modules.APKV3Block, want v3Expected) {
		t.Helper()
		if block == nil || block.Status != want.status || block.Reason != want.reason {
			t.Fatalf("unexpected block result: %+v, expected %+v", block, want)
		}
		if want.status != "VERIFIED" {
			return
		}
		if len(block.Signers) != 1 {
			t.Fatal("wrong number of block signers", block.Signers)
		}
		signer := block.Signers[0]
		var lineage []string
		for _, node := range signer.Lineage {
			lineage = append(lineage, node.CertificateSHA256)
		}
		if signer.CertificateSHA256 != want.certificate || signer.MinSDK == nil || *signer.MinSDK != want.minSDK ||
			signer.MaxSDK == nil || *signer.MaxSDK != want.maxSDK || !reflect.DeepEqual(lineage, want.lineage) {
			t.Fatalf("unexpected signed SDK ranges or rotation proof: %+v, expected %+v", signer, want)
		}
	}
	check := func(report *model.Report, casePath string) {
		t.Helper()
		if report.Conclusion != "INCONCLUSIVE" {
			t.Fatal("APK signature coverage altered the overall forensic conclusion")
		}
		v, err := vault.Open(casePath, filepath.Join(config.KeyRoot, report.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		data, err := v.ReadVerified("apk.signatures.json")
		if err != nil {
			diag, _ := v.ReadVerified("apk.signatures.failure.0000.json")
			t.Fatalf("signed verification result missing: %v, diagnostic: %s", err, diag)
		}
		var work struct {
			Crypto  string              `json:"cryptography"`
			Batches []apkSignatureBatch `json:"batches"`
		}
		if err = json.Unmarshal(data, &work); err != nil || work.Crypto != config.APKSignatures.RuntimeVersion() || len(work.Batches) != 1 ||
			len(work.Batches[0].Rows) != len(fixtures) || len(work.Batches[0].ArchiveSHA256) != 64 ||
			work.Batches[0].Diagnostics != "" {
			diag, _ := v.ReadVerified("apk.signatures.failure.0000.json")
			t.Fatalf("verifier failed to account for the pinned APKs: %v %s %s", err, data, diag)
		}
		checkQFSignerFixture(t, report, v)
		seen := map[string]bool{}
		for _, row := range work.Batches[0].Rows {
			original, err := v.ReadVerified(row.Artifact)
			if err != nil || fmt.Sprintf("%x", sha256.Sum256(original)) != row.SHA256 || seen[row.SHA256] {
				t.Fatalf("APK row is not bound to its original: %+v, %v", row, err)
			}
			seen[row.SHA256] = true
			want, ok := expectedByDigest[row.SHA256]
			var certs []string
			for _, signer := range row.V2Signers {
				certs = append(certs, signer.CertificateSHA256)
			}
			if !ok || row.Status != want.status || row.Reason != want.reason || !reflect.DeepEqual(certs, want.certificates) ||
				len(row.HigherSchemeBlocks) != len(want.higher) || len(want.higher) > 0 && !reflect.DeepEqual(row.HigherSchemeBlocks, want.higher) {
				t.Fatalf("unexpected signature result: %+v, expected %+v", row, want)
			}
			if wantV3, exists := v3ByDigest[row.SHA256]; exists {
				checkBlock(row.V3, wantV3)
			} else if row.V3 != nil {
				t.Fatal("v3 reported for an APK without that block", row.Artifact)
			}
			if wantV31, exists := v31ByDigest[row.SHA256]; exists {
				checkBlock(row.V31, wantV31.block)
				if result := row.V31Rotation; result == nil || result.Status != wantV31.rotationStatus || result.Reason != wantV31.reason {
					t.Fatalf("unexpected v3.1 coordination result for %s: %+v, expected %+v", row.SHA256, result, wantV31)
				}
				if row.V31.Status == "VERIFIED" && row.V31.Signers[0].TargetsDevelopmentRelease !=
					(wantV31.reason == "V31_DEVELOPMENT_TARGET_AND_LINEAGE_MATCH") {
					t.Fatalf("development SDK marker was altered for %s", row.SHA256)
				}
			} else if row.V31 != nil || row.V31Rotation != nil {
				t.Fatal("v3.1 reported for an APK without that block", row.Artifact)
			}
			switch row.SHA256 {
			case "5d6554386a76c453499b6bb6e3a4b183eb5098f89058fedbec101c39588edc6b":
				m := row.Manifest
				if m == nil || m.Status != "READ" || m.Package != "android.appsecurity.cts.tinyapp" ||
					m.VersionCode == nil || *m.VersionCode != 10 || m.VersionCodeMajor != nil || m.VersionUnresolved ||
					m.SHA256 != "8b3de63a282652221162cdc327f424924ac3c7c24e642035975a1ee7a395c4dc" {
					t.Fatalf("wrong authenticated manifest identity: %+v", m)
				}
				if sdk := m.SDK; sdk == nil || sdk.Status != "READ" || sdk.MinSDK == nil || *sdk.MinSDK != 23 ||
					sdk.TargetSDK == nil || *sdk.TargetSDK != 23 || sdk.MaxSDK != nil {
					t.Fatalf("wrong authenticated uses-sdk declaration: %+v", sdk)
				}
			case "2eb9627c2fea5e72c8c7f033ff73292a738b5da37f7137c989cea949115a4849", "b9513e617253cc5864bccd731adeae270861e690a8dae86c15b1ee2aa3f867f4":
				m := row.Manifest
				if m == nil || m.Status != "NOT_ASSESSED" || m.Package != "" || m.SHA256 != "" || m.SDK != nil {
					t.Fatalf("unchecked signing coverage returned manifest identity: %+v", m)
				}
			}
		}
		for _, item := range report.Checks {
			if item.ID == "androidqf-apk-signatures" {
				if item.Status != "PARTIAL" || item.Artifact != "apk.signatures.json" || item.ArtifactSHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
					t.Fatalf("signature coverage was not bound to the signed report: %+v", item)
				}
				return
			}
		}
		t.Fatal("missing APK signature coverage check")
	}
	report, casePath, err := ImportAndroidQF(t.Context(), config, capture, true)
	if err != nil {
		t.Fatal(err)
	}
	check(report, casePath)
	if err = os.Rename(capture, capture+".moved"); err != nil {
		t.Fatal(err)
	}
	replay, replayPath, err := Reanalyze(t.Context(), config, casePath, filepath.Join(config.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	check(replay, replayPath)
	result, err := CompareAPKVersions(t.Context(), casePath, filepath.Join(config.KeyRoot, report.CaseID+".key"),
		replayPath, filepath.Join(config.KeyRoot, replay.CaseID+".key"), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Baseline.CheckStatus != "PARTIAL" || result.Baseline.Authenticated == 0 ||
		result.Baseline.Authenticated != result.Comparison.Authenticated || len(result.Rows) == 0 {
		t.Fatalf("import and replay comparison lost authenticated evidence: %+v", result)
	}
	found := false
	for _, row := range result.Rows {
		if row.Status != "UNCHANGED" && row.Status != "AMBIGUOUS" || len(row.Baseline) != len(row.Comparison) {
			t.Fatalf("replay changed the original APK set: %+v", row)
		}
		for i, original := range row.Baseline {
			copied := row.Comparison[i]
			if original.SHA256 != copied.SHA256 || original.ManifestSHA256 != copied.ManifestSHA256 || original.Artifact == copied.Artifact ||
				!reflect.DeepEqual(original.ManifestSDK, copied.ManifestSDK) {
				t.Fatalf("replay evidence remapping lost provenance: %+v -> %+v", original, copied)
			}
			if original.SHA256 == "5d6554386a76c453499b6bb6e3a4b183eb5098f89058fedbec101c39588edc6b" &&
				row.Package == "android.appsecurity.cts.tinyapp" && original.LongVersionCode == "10" && copied.LongVersionCode == "10" && original.ManifestSDK != nil {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("pinned real APK version missing from comparison")
	}
	if err = vault.Export(replayPath, filepath.Join(root, "replayed-signatures.zip")); err != nil {
		t.Fatal(err)
	}
	t.Run("release and preview SDK signer continuity between preserved APKs", func(t *testing.T) {
		importVector := func(name string) (string, string) {
			t.Helper()
			dir := t.TempDir()
			data, err := os.ReadFile(filepath.Join(capture+".moved", name))
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
				t.Fatal(err)
			}
			report, path, err := ImportAndroidQF(t.Context(), config, dir, true)
			if err != nil {
				t.Fatal(err)
			}
			return path, filepath.Join(config.KeyRoot, report.CaseID+".key")
		}
		left, leftKey := importVector("v2-only-with-rsa-pkcs1-sha256-2048.apk")
		for _, vector := range []struct {
			name    string
			want    []string
			start   []uint32
			preview uint32
		}{
			{"golden-aligned-v2v3-lineage-out.apk", []string{"SAME_SIGNERS", "BASELINE_TO_COMPARISON"}, []uint32{24, 28}, 0},
			{"v31-rsa-2048_2-tgt-34-1-tgt-28.apk", []string{"SAME_SIGNERS", "SAME_SIGNERS", "BASELINE_TO_COMPARISON"}, []uint32{24, 28, 34}, 0},
			{"v31-tgt-34-v3-attr-value-33.apk", []string{"SAME_SIGNERS", "UNVERIFIED"}, []uint32{24, 28}, 0},
			{"v2-only-with-ecdsa-sha256-p256.apk", []string{"DIFFERENT_SIGNERS"}, []uint32{24}, 0},
			{"v31-rsa-2048_2-tgt-33-1-tgt-28.apk", []string{"SAME_SIGNERS", "SAME_SIGNERS", "BASELINE_TO_COMPARISON", "BASELINE_TO_COMPARISON"}, []uint32{24, 28, 33, 32}, 32},
			{"v31-rsa-2048_2-tgt-10000-dev-release.apk", []string{"SAME_SIGNERS", "SAME_SIGNERS", "BASELINE_TO_COMPARISON", "BASELINE_TO_COMPARISON"}, []uint32{24, 28, 10001, 10000}, 10000},
		} {
			right, rightKey := importVector(vector.name)
			compared, err := CompareAPKVersions(t.Context(), left, leftKey, right, rightKey, true)
			if err != nil || len(compared.Rows) != 1 || compared.Rows[0].Status != "SAME_VERSION_DIFFERENT_BYTES" {
				t.Fatalf("real APK comparison for %s: %+v, %v", vector.name, compared, err)
			}
			got := compared.Rows[0].Signing
			if len(got) != len(vector.want) {
				t.Fatalf("signature ranges for %s: %+v", vector.name, got)
			}
			for i, interval := range got {
				isPreview := vector.preview != 0 && i == len(got)-1
				if interval.MinSDK != vector.start[i] || interval.Status != vector.want[i] || interval.Preview != isPreview ||
					isPreview && interval.MaxSDK != vector.preview {
					t.Fatalf("wrong signature range for %s: %+v", vector.name, interval)
				}
				if interval.Status == "BASELINE_TO_COMPARISON" &&
					!reflect.DeepEqual(interval.Comparison.LineageSHA256, []string{rsa, successor}) {
					t.Fatalf("AOSP rotation lost its signed lineage: %+v", interval)
				}
			}
		}
	})
	t.Run("cryptographic source stamp coverage", func(t *testing.T) {
		const third = "bb77a72efc60e66501ab75953af735874f82cfe52a70d035186a01b3482180f3"
		lineage := []modules.APKLineageMember{{CertificateSHA256: rsa, Flags: 23}, {CertificateSHA256: successor, Flags: 23}}
		fixtures := []struct {
			name, digest string
			stamp        modules.APKSourceStamp
		}{
			{"v2-only-with-stamp.apk", "0ba86c3d4e748387e7a9c92961b79c4c9f2f52e92dfb1815ce002c3d797de256", modules.APKSourceStamp{
				Status: "VERIFIED", Reason: "STAMP_SIGNATURES_AND_CONTENT_MATCH", CertificateSHA256: rsa, VerifiedSchemes: []uint32{2},
			}},
			{"v3-only-with-stamp.apk", "40a1f35b9306f782e46d5f2a2dd8b26f655f7c25363e587132bcfdd47227a5c0", modules.APKSourceStamp{
				Status: "VERIFIED", Reason: "STAMP_SIGNATURES_AND_CONTENT_MATCH", CertificateSHA256: rsa, VerifiedSchemes: []uint32{3},
			}},
			{"stamp-1-v31-tgt-34-signer.apk", "546bde6749caf581577ec6d5dbf5782b33de0d3814301e56f685c41106fa62c9", modules.APKSourceStamp{
				Status: "PARTIAL", Reason: "STAMP_VERIFIED_FOR_SUPPORTED_SCOPE", CertificateSHA256: rsa, VerifiedSchemes: []uint32{2, 3},
				UnassessedSchemes: []uint32{1, 31}, TimestampEpoch: "1711056639",
			}},
			{"stamp-certificate-mismatch.apk", "3617dfddd930c53af112b516913b3756f35dfa8f28e483d7e71ad2c84f04097d", modules.APKSourceStamp{
				Status: "INVALID", Reason: "STAMP_CERTIFICATE_DIGEST_MISMATCH",
			}},
			{"stamp-valid-timestamp-value-modified.apk", "d8935631d8b78d699156caec426570c1189b4dbb89d4de334a97ef3259a49eed", modules.APKSourceStamp{
				Status: "INVALID", Reason: "SIGNATURE_MISMATCH",
			}},
			{"stamp-without-block.apk", "c17aee8a039d14ce384e2d88531289570c910bf54d64e9f3e993783994466ed0", modules.APKSourceStamp{
				Status: "INVALID", Reason: "STAMP_BLOCK_MISSING",
			}},
			{"stamp-without-apk-signature.apk", "a6c6d0456c5ea9040078fc2adf1b6487d532e5c01394d367daae33e639a8c7eb", modules.APKSourceStamp{
				Status: "UNSUPPORTED", Reason: "NO_VERIFIED_STAMP_CONTENT_SCHEME",
			}},
			{"valid-stamp.apk", "63620b13925dbd5e13915f9b917cb064f87f353b4d81af622113352bb7749a0b", modules.APKSourceStamp{
				// apksigner 31.0.2 verifies the stamp for this AOSP vector. Guard
				// verifies both v2 and v3 digest records and leaves v1 unassessed.
				Status: "PARTIAL", Reason: "STAMP_VERIFIED_FOR_SUPPORTED_SCOPE", CertificateSHA256: rsa,
				VerifiedSchemes: []uint32{2, 3}, UnassessedSchemes: []uint32{1},
			}},
			{"v2-only-with-rsa-pkcs1-sha256-2048.apk", "b11e85df088c3474b2d0f266f1a4863744162fc44b4b53a87d3432f03dce25c6", modules.APKSourceStamp{
				Status: "NOT_PRESENT", Reason: "SOURCE_STAMP_NOT_PRESENT",
			}},
			{"stamp-lineage-valid.apk", "c8994015f29817823e13063bc96f22c50d38e3bdc4df7e039f37bf31ec551603", modules.APKSourceStamp{
				Status: "PARTIAL", Reason: "STAMP_VERIFIED_FOR_SUPPORTED_SCOPE", CertificateSHA256: successor,
				VerifiedSchemes: []uint32{2, 3}, UnassessedSchemes: []uint32{1}, Lineage: lineage,
			}},
			{"stamp-lineage-with-3-signers.apk", "874ffdc5cfc6e425bd716d0ff091d9f6ded85c48d02ce31a16381f59278f60ea", modules.APKSourceStamp{
				Status: "PARTIAL", Reason: "STAMP_VERIFIED_FOR_SUPPORTED_SCOPE", CertificateSHA256: third,
				VerifiedSchemes: []uint32{2, 3}, UnassessedSchemes: []uint32{1},
				Lineage: []modules.APKLineageMember{{CertificateSHA256: rsa, Flags: 23}, {CertificateSHA256: successor, Flags: 23}, {CertificateSHA256: third, Flags: 23}},
			}},
			{"stamp-lineage-invalid.apk", "74ba59dd5b403e49a7650490477ddd1acda68998f3d015c04d71f8ead1ada284", modules.APKSourceStamp{
				Status: "INVALID", Reason: "SIGNING_LINEAGE_TERMINAL_CERTIFICATE_MISMATCH",
			}},
			{"stamp-unknown-attr.apk", "76f0ab806c992c465778d49f86bbc3c2f3b3d7507992b71ee5ab34cf52283c43", modules.APKSourceStamp{
				Status: "PARTIAL", Reason: "STAMP_VERIFIED_FOR_SUPPORTED_SCOPE", CertificateSHA256: rsa,
				VerifiedSchemes: []uint32{2, 3}, UnassessedSchemes: []uint32{1}, UnassessedAttributes: true,
			}},
		}
		input := t.TempDir()
		byDigest := map[string]modules.APKSourceStamp{}
		for _, fixture := range fixtures {
			data, err := os.ReadFile(filepath.Join(fixtureRoot, fixture.name))
			if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != fixture.digest {
				t.Fatalf("AOSP stamp vector verification failed for %s: %v", fixture.name, err)
			}
			if err = os.WriteFile(filepath.Join(input, fixture.name), data, 0600); err != nil {
				t.Fatal(err)
			}
			byDigest[fixture.digest] = fixture.stamp
		}
		verifyStamps := func(report *model.Report, path string) {
			t.Helper()
			v, err := vault.Open(path, filepath.Join(config.KeyRoot, report.CaseID+".key"))
			if err != nil {
				t.Fatal(err)
			}
			data, err := v.ReadVerified(apkSignatureArtifact)
			var inventory apkSignatureInventory
			if err != nil || json.Unmarshal(data, &inventory) != nil || len(inventory.Batches) != 1 || len(inventory.Batches[0].Rows) != len(fixtures) {
				t.Fatalf("stamp vector inventory failed: %v", err)
			}
			for _, row := range inventory.Batches[0].Rows {
				want, exists := byDigest[row.SHA256]
				if !exists || row.SourceStamp == nil || !reflect.DeepEqual(want, *row.SourceStamp) {
					t.Fatalf("stamp vector %s yielded %+v, want %+v", row.SHA256, row.SourceStamp, want)
				}
				if row.SHA256 == fixtures[4].digest && (row.Status != "VERIFIED" || !row.HasAuthenticatedManifest()) {
					t.Fatal("a changed stamp attribute invalidated the independent APK signature")
				}
			}
			for _, check := range report.Checks {
				if check.ID == "androidqf-apk-source-stamps" && check.Status == "PARTIAL" && check.Artifact == apkSignatureArtifact &&
					check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(data)) {
					return
				}
			}
			t.Fatal("stamp coverage lacks the signed inventory reference")
		}
		report, original, err := ImportAndroidQF(t.Context(), config, input, true)
		if err != nil {
			t.Fatal(err)
		}
		verifyStamps(report, original)
		replay, derivative, err := Reanalyze(t.Context(), config, original, filepath.Join(config.KeyRoot, report.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		verifyStamps(replay, derivative)

		importStamp := func(name string) (string, string) {
			t.Helper()
			dir := t.TempDir()
			data, err := os.ReadFile(filepath.Join(input, name))
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
				t.Fatal(err)
			}
			report, path, err := ImportAndroidQF(t.Context(), config, dir, true)
			if err != nil {
				t.Fatal(err)
			}
			return path, filepath.Join(config.KeyRoot, report.CaseID+".key")
		}
		left, leftKey := importStamp("v2-only-with-stamp.apk")
		right, rightKey := importStamp("stamp-lineage-valid.apk")
		compared, err := CompareAPKVersions(t.Context(), left, leftKey, right, rightKey, true)
		if err != nil || len(compared.Rows) != 1 || compared.Rows[0].Stamp == nil {
			t.Fatalf("stamp continuity failed for preserved APKs: %+v, %v", compared, err)
		}
		stamp := compared.Rows[0].Stamp
		if stamp.Status != "BASELINE_TO_COMPARISON" || !reflect.DeepEqual(stamp.SharedSchemes, []uint32{2}) ||
			stamp.Baseline.CertificateSHA256 != rsa || stamp.Comparison.CertificateSHA256 != successor ||
			!reflect.DeepEqual(stamp.Comparison.Lineage, lineage) {
			t.Fatalf("wrong stamp continuity result: %+v", stamp)
		}
	})
}
