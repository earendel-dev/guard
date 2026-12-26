//go:build linux && amd64

package process

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestLegacyAPK(t *testing.T) {
	root := os.Getenv("GUARD_TEST_APKSIGNER_ROOT")
	if root == "" {
		t.Skip("requires reviewed Ubuntu JRE and apksigner")
	}
	profile, _ := sandboxFixture(t)
	// AOSP apksig commit 184702d9d18877edf9e5296c4e191cf0aa2b5fbb.
	digests := map[string]string{
		"v1-only-two-signers.apk": "f753f6d42052d12997e3650750e9d96f4a45b3cf31e650ec3c90ba6375233162",
		"v2-stripped.apk":         "96c72698d495c033d3576ade17079890ba92350c0f52ea7a4923ce4f39310e20",
	}
	for name, want := range map[string]string{"v1-only-two-signers.apk": "VERIFIED_API_26", "v2-stripped.apk": "NOT_VERIFIED"} {
		data, e := os.ReadFile(filepath.Join(os.Getenv("GUARD_TEST_APKSIG_FIXTURES"), name))
		if e != nil {
			t.Fatal(e)
		}
		if fmt.Sprintf("%x", sha256.Sum256(data)) != digests[name] {
			t.Fatal("unexpected fixture digest")
		}
		var leaves []LegacyLeaf
		if got := APKV1Details(t.Context(), profile, root, data, &leaves); got != want {
			t.Errorf("%s: %s", name, got)
		}
		if want == "VERIFIED_API_26" && len(leaves) != 2 || want == "NOT_VERIFIED" && len(leaves) != 0 {
			t.Fatalf("unexpected signer count %d", len(leaves))
		}
		if name == "v2-stripped.apk" {
			if a, b := APKV1Nougat(t.Context(), profile, root, data); a != "NOT_VERIFIED" || b != "NOT_VERIFIED" {
				t.Fatal(a, b)
			}
			if got := APKV1Historical(t.Context(), profile, root, data, &leaves); got != "VERIFIED_API_23" || len(leaves) != 1 {
				t.Fatalf("historical JAR status %s with %d certificates", got, len(leaves))
			}
			if got := checkAPKV1(t.Context(), profile, root, data, &leaves, "22"); got != "NOT_RUN" || len(leaves) != 0 {
				t.Fatal("unapproved SDK or stale leaves")
			}
		}
		if got := APKV1(t.Context(), profile, t.TempDir(), data); got != "BLOCKED" {
			t.Fatal("missing runtime was accepted")
		}
	}
}
