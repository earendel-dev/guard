package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

func TestAndroidInstallSourcesReportAgreementAndCoverage(t *testing.T) {
	listed := `package:/data/app/~~sample==/base.apk=org.agree installer=org.store uid:10000
package:org.differ installer=org.store
package:org.null installer=null
package:org.double installer=org.one installer=org.two
package:org.repeat installer=org.one
package:org.repeat installer=org.one
package:org.alias installer=org.store
package:org.unparsed installer=org.store;unexpected
package:org.nested installer=org.store
package:org.hidden installer=org.store
unrecognized package line`
	dumped := `Permissions:
 Package [org.outside] (12345):
  installerPackageName=org.store
Packages:
 Package [org.agree] (1):
  installerPackageName=org.store
  initiatingPackageName=org.initiator
  originatingPackageName=null
  updateOwnerPackageName=org.owner
  packageSource=2
 Package [org.differ] (2):
  installerPackageName=org.other
 Package [org.null] (3):
  installerPackageName=null
 Package [org.double] (4):
  installerPackageName=org.one
 Package [org.repeat] (5):
  installerPackageName=org.one
 Package [org.alias] (6):
  compat name=org.real
  installerPackageName=org.store
 Package [org.unparsed] (7):
  installerPackageName=org.store
 Package [org.nested] (8):
  User 0: installed=true
   installerPackageName=org.store
Hidden system packages:
 Package [org.hidden] (9):
  installerPackageName=org.store`
	inventory := compareAndroidInstallSources(installSourceChecks(listed, dumped), map[string]string{"packages": listed, "permissions": dumped})
	if inventory.List.ParseStatus != "PARTIAL" || inventory.List.UnparsedRows != 1 || inventory.Dump.ParseStatus != "PARSED" ||
		inventory.Dump.ParsedRows != 8 || len(inventory.Rows) != 9 {
		t.Fatalf("wrong source coverage: %+v", inventory)
	}
	want := map[string]string{
		"org.agree": "AGREE", "org.differ": "DIFFER", "org.null": "UNASSESSED", "org.double": "AMBIGUOUS",
		"org.repeat": "AMBIGUOUS", "org.alias": "AMBIGUOUS", "org.unparsed": "UNASSESSED",
		"org.nested": "UNASSESSED", "org.hidden": "UNASSESSED",
	}
	for _, row := range inventory.Rows {
		if row.Status != want[row.Package] {
			t.Fatalf("unexpected comparison: %+v", row)
		}
	}
	match := inventory.Rows[0]
	roles := match.Dump[0].Fields
	if match.Package != "org.agree" || match.List[0].Line != 1 || roles["installer"].Line != 6 ||
		roles["initiator"].Value != "org.initiator" || roles["originator"].Status != "NULL" ||
		roles["update_owner"].Value != "org.owner" || roles["source_category"].Value != "2" {
		t.Fatalf("source claims lost roles or line references: %+v", roles)
	}
}

func TestAndroidInstallSourcesRejectIncompleteOrAmbiguousViews(t *testing.T) {
	const listed = "package:org.example installer=org.store\n"
	const dump = "Packages:\n Package [org.example] (1):\n  installerPackageName=org.store\n"
	for _, tc := range []struct {
		name, body, captureStatus, wantStatus string
		wrongDigest                           bool
	}{
		{"capture truncated", dump, "PARTIAL", "NOT_RUN", false},
		{"repeated active section", dump + dump, "COMPLETED", "AMBIGUOUS_SECTION", false},
		{"incorrect recorded digest", dump, "COMPLETED", "DIGEST_MISMATCH", true},
		{"record budget", "Packages:\n" + strings.Repeat(" Package [org.example] (1):\n", maxInstallSourceRows+1), "COMPLETED", "LIMIT_EXCEEDED", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checks := installSourceChecks(listed, tc.body)
			checks[1].Status = tc.captureStatus
			if tc.wrongDigest {
				checks[1].ArtifactSHA256 = checks[0].ArtifactSHA256
			}
			inventory := compareAndroidInstallSources(checks, map[string]string{"packages": listed, "permissions": tc.body})
			if inventory.Dump.ParseStatus != tc.wantStatus || len(inventory.Rows) != 1 ||
				len(inventory.Rows[0].Dump) != 0 || inventory.Rows[0].Status != "UNASSESSED" {
				t.Fatalf("incomplete input yielded an installer comparison: %+v", inventory)
			}
		})
	}
}

func installSourceChecks(listed, dumped string) []model.Check {
	return []model.Check{
		{ID: "packages", Status: "COMPLETED", Artifact: "packages.txt", ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(listed)))},
		{ID: "permissions", Status: "COMPLETED", Artifact: "permissions.txt", ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(dumped)))},
	}
}

func TestAndroidInstallSourcesAcquisitionAndReplay(t *testing.T) {
	root := t.TempDir()
	adb, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pin, err := broker.Digest(adb)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{ADB: adb, ADBSHA256: pin, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys")}
	callLog := filepath.Join(root, "commands")
	t.Setenv("GUARD_ADB_FIXTURE", "1")
	t.Setenv("GUARD_ADB_INSTALL_SOURCE_FIXTURE", "1")
	t.Setenv("GUARD_FIXTURE_CALL_LOG", callLog)
	report, err := New(cfg).Run(t.Context(), "FIXTURE", true, false)
	if err != nil {
		t.Fatal(err)
	}
	assertReport := func(report *model.Report, path string) []byte {
		t.Helper()
		opened, err := vault.Open(path, filepath.Join(cfg.KeyRoot, report.CaseID+".key"))
		if err != nil {
			t.Fatal(err)
		}
		data, err := opened.ReadVerified(installSourceArtifact)
		if err != nil {
			t.Fatal(err)
		}
		var inventory installSourceInventory
		if err = json.Unmarshal(data, &inventory); err != nil || len(inventory.Rows) != 1 || inventory.Rows[0].Status != "AGREE" ||
			len(inventory.Rows[0].Users) != 1 || inventory.Rows[0].Users[0] != (packageUserComparison{UID: 10000, UserID: 0, Status: "AGREE", DumpLine: 7}) {
			t.Fatalf("installed-source comparison failed: %+v, %v", inventory, err)
		}
		for _, input := range []installSourceInput{inventory.List, inventory.Dump} {
			original, err := opened.ReadVerified(input.Artifact)
			if err != nil || input.SHA256 != fmt.Sprintf("%x", sha256.Sum256(original)) || input.CapturedAt == nil {
				t.Fatalf("source binding failed: %+v, %v", input, err)
			}
		}
		for _, id := range []string{"android-install-sources", "android-package-user-correlation"} {
			found := false
			for _, check := range report.Checks {
				if check.ID == id && check.Status == "COMPLETED" && check.Artifact == installSourceArtifact &&
					check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(data)) {
					found = true
				}
			}
			if !found {
				t.Fatalf("report did not bind %s", id)
			}
		}
		return data
	}
	path, key := filepath.Join(cfg.EvidenceRoot, report.CaseID), filepath.Join(cfg.KeyRoot, report.CaseID+".key")
	before := assertReport(report, path)
	calls, err := os.ReadFile(callLog)
	if err != nil {
		t.Fatal(err)
	}
	replayed, derived, err := Reanalyze(t.Context(), cfg, path, key)
	if err != nil {
		t.Fatal(err)
	}
	if after := assertReport(replayed, derived); !bytes.Equal(before, after) {
		t.Fatal("offline replay changed the comparison or acquisition provenance")
	}
	if after, err := os.ReadFile(callLog); err != nil || !bytes.Equal(calls, after) {
		t.Fatalf("offline replay contacted the fake ADB: %v", err)
	}
}
