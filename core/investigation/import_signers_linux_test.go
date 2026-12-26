//go:build linux && amd64

package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

func writeQFSignerFixture(t *testing.T, capture string, certs map[string]string) {
	t.Helper()
	digests := func(name string) string {
		t.Helper()
		content, err := os.ReadFile(filepath.Join(capture, name+".apk"))
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(content))
	}
	data := fmt.Appendf(nil, `[
{"name":"android.appsecurity.cts.tinyapp","files":[{"sha256":"%s","certificate":{"Sha256":"%s"},"verified_certificate":true}]},
{"name":"com.fixture.ancestor","files":[{"sha256":"%s","certificate":{"Sha256":"%s"}}]},
{"name":"com.fixture.different","files":[{"sha256":"%s","certificate":{"Sha256":"%s"}}]},
{"name":"com.fixture.rotated","files":[{"sha256":"%s","certificate":{"Sha256":"%s"}}]},
{"name":"com.fixture.invalidrotation","files":[{"sha256":"%s","certificate":{"Sha256":"%s"}}]},
{"name":"com.fixture.unverified","files":[{"sha256":"%s","certificate":{"Sha256":"%s"}}]},
{"name":"com.fixture.missing","files":[{"sha256":"%s","certificate":{"Sha256":"%s"}}]},
{"name":"com.fixture.conflict","files":[{"sha256":"%s","certificate":{"Sha256":"%s"}}]},
{"name":"com.fixture.conflictingpackage","files":[{"sha256":"%s","certificate":{"Sha256":"%s"}}]},
{"name":"com.fixture.packageonly","files":[{"sha256":"%s"}]}
]`,
		digests("v2-only-with-rsa-pkcs1-sha256-2048"), strings.ToUpper(certs["rsa"]),
		digests("golden-aligned-v3-lineage-out"), certs["rsa"],
		digests("v3-only-with-ecdsa-sha256-p256"), certs["rsa"],
		digests("v31-rsa-2048_2-tgt-34-1-tgt-28"), certs["successor"],
		digests("v31-tgt-34-v3-attr-value-33"), certs["successor"],
		digests("golden-aligned-v1-out"), certs["rsa"],
		strings.Repeat("f", 64), certs["rsa"],
		digests("v2-only-with-ecdsa-sha256-p256"), certs["ec"],
		digests("v2-only-with-ecdsa-sha256-p256"), certs["ec"],
		digests("v2-only-with-rsa-pss-sha256-2048"))
	if err := os.WriteFile(filepath.Join(capture, "packages.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func checkQFSignerFixture(t *testing.T, report *model.Report, v *vault.Vault) {
	t.Helper()
	raw, err := v.ReadVerified(qfSignerCorrelations)
	if err != nil {
		t.Fatal(err)
	}
	var record qfSignerCorrelationInventory
	if err = json.Unmarshal(raw, &record); err != nil || record.Schema != 1 ||
		record.PackageInventory != qfPackageInventory || record.SignatureArtifact != apkSignatureArtifact || len(record.Rows) != 9 {
		t.Fatalf("invalid signer correlation inventory: %+v, %v", record, err)
	}
	for artifact, digest := range map[string]string{record.PackageInventory: record.PackageSHA256, record.SignatureArtifact: record.SignatureSHA256} {
		body, err := v.ReadVerified(artifact)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(body)) != digest {
			t.Fatalf("source binding failed for %s: %v", artifact, err)
		}
	}
	expected := map[string]struct {
		status   string
		verified []string
		active   []string
		ancestor []string
	}{
		"android.appsecurity.cts.tinyapp": {qfSignerMatch, []string{"v2"}, []string{"v2"}, nil},
		"com.fixture.ancestor":            {qfAncestorMatch, []string{"v3"}, nil, []string{"v3"}},
		"com.fixture.different":           {qfNoSignerMatch, []string{"v3"}, nil, nil},
		"com.fixture.rotated":             {qfSignerMatch, []string{"v2", "v3", "v3.1"}, []string{"v3.1"}, nil},
		"com.fixture.invalidrotation":     {qfNoSignerMatch, []string{"v2", "v3"}, nil, nil},
		"com.fixture.unverified":          {qfNoVerifiedSigner, nil, nil, nil},
		"com.fixture.missing":             {qfAPKNotPreserved, nil, nil, nil},
		"com.fixture.conflict":            {qfSourceConflict, nil, nil, nil},
		"com.fixture.conflictingpackage":  {qfSourceConflict, nil, nil, nil},
	}
	for _, row := range record.Rows {
		want, ok := expected[row.Package]
		if !ok || row.FileIndex != 0 || row.Status != want.status || !reflect.DeepEqual(row.VerifiedSchemes, want.verified) ||
			!reflect.DeepEqual(row.SignerMatchSchemes, want.active) || !reflect.DeepEqual(row.LineageMatchSchemes, want.ancestor) {
			t.Fatalf("unexpected signer comparison: %+v, expected %+v", row, want)
		}
		delete(expected, row.Package)
		if row.Status == qfAPKNotPreserved {
			if row.APK != "" {
				t.Fatal("missing APK acquired an evidence reference")
			}
			continue
		}
		apk, err := v.ReadVerified(row.APK)
		if err != nil || row.APKSHA256 != fmt.Sprintf("%x", sha256.Sum256(apk)) {
			t.Fatalf("APK binding failed for %s: %v", row.Package, err)
		}
	}
	wantPackages := map[string]string{
		"android.appsecurity.cts.tinyapp": qfManifestMatch,
		"com.fixture.ancestor":            qfManifestMismatch,
		"com.fixture.different":           qfManifestMismatch,
		"com.fixture.rotated":             qfManifestMismatch,
		"com.fixture.invalidrotation":     qfManifestMismatch,
		"com.fixture.unverified":          qfManifestGap,
		"com.fixture.missing":             qfAPKNotPreserved,
		"com.fixture.conflict":            qfManifestMismatch,
		"com.fixture.conflictingpackage":  qfManifestMismatch,
		"com.fixture.packageonly":         qfManifestMismatch,
	}
	for _, item := range record.PackageRows {
		if wantPackages[item.Reported] != item.Status {
			t.Fatalf("wrong manifest comparison: %+v", item)
		}
		delete(wantPackages, item.Reported)
	}
	if len(wantPackages) != 0 {
		t.Fatal("manifest comparison omitted claims", wantPackages)
	}
	signedChecks := map[string]bool{}
	for _, check := range report.Checks {
		if check.ID == "androidqf-reported-signer-correlation" || check.ID == "androidqf-manifest-package-correlation" {
			if check.Status != "PARTIAL" || check.Artifact != qfSignerCorrelations || check.ArtifactSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
				t.Fatalf("unbound or incorrect signed report coverage: %+v", check)
			}
			signedChecks[check.ID] = true
		}
	}
	if len(signedChecks) != 2 {
		t.Fatal("signed report omitted a comparison")
	}
}
