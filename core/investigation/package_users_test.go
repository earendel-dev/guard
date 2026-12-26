package investigation

import (
	"slices"
	"strings"
	"testing"
)

func TestAndroidPackageUsersCompareOnlyExplicitAccounts(t *testing.T) {
	list := `package:org.example installer=org.store uid:1010000,10000
package:org.other uid:2010000
package:org.missing uid:10000
package:org.ambiguous uid:10000
package:org.sameuser uid:10000,10001
package:org.repeated uid:10000,10000
package:org.nolistuid
package:org.invaliduid uid:2147483648`
	dump := `Packages:
 Package [org.example] (1):
  appId=10000
  User 0: ceDataInode=42 installed=true hidden=false enabled=0
  User 10: installed=false hidden=false
  User 11: installed=true
 Package [org.other] (2):
  userId=9999
  User 20: installed=true
 Package [org.missing] (3):
  appId=10000
   User 0: installed=true
  User 10: installed=true
 Package [org.ambiguous] (4):
  appId=10000
  User 0: installed=false
  User 0: installed=true
 Package [org.sameuser] (5):
  appId=10000
  User 0: installed=true
 Package [org.repeated] (6):
  appId=10000
  User 0: installed=true
 Package [org.nolistuid] (7):
  appId=10000
  User 0: installed=true
 Package [org.invaliduid] (8):
  appId=10000
  User 0: installed=true`
	inventory := compareAndroidInstallSources(installSourceChecks(list, dump), map[string]string{"packages": list, "permissions": dump})
	expected := map[string][]packageUserComparison{
		"org.example":   {{10000, 0, "AGREE", 4}, {1010000, 10, "INSTALL_STATE_DIFFERS", 5}},
		"org.other":     {{2010000, 20, "APP_ID_DIFFERS", 9}},
		"org.missing":   {{10000, 0, "UNASSESSED", 0}},
		"org.ambiguous": {{10000, 0, "AMBIGUOUS", 16}},
		"org.sameuser":  {{10000, 0, "AMBIGUOUS", 20}, {10001, 0, "AMBIGUOUS", 20}},
	}
	if len(inventory.Rows) != 8 || inventory.List.InvalidUsers != 2 {
		t.Fatalf("wrong package user coverage: %+v", inventory)
	}
	for _, row := range inventory.Rows {
		if !slices.Equal(row.Users, expected[row.Package]) {
			t.Fatalf("wrong user evidence for %s: %+v, want %+v", row.Package, row.Users, expected[row.Package])
		}
	}
	if status, _ := summarizePackageUsers(inventory); status != "PARTIAL" {
		t.Fatalf("differences and ambiguity yielded %s", status)
	}
}

func TestAndroidPackageUserBudgetPreservesInstallerComparison(t *testing.T) {
	list := "package:org.example installer=org.store uid:10000\n"
	dump := "Packages:\n Package [org.example] (1):\n  appId=10000\n  installerPackageName=org.store\n" +
		strings.Repeat("  User 0: installed=true\n", maxPackageUserRows+1)
	inventory := compareAndroidInstallSources(installSourceChecks(list, dump), map[string]string{"packages": list, "permissions": dump})
	if !inventory.Dump.UserLimit || len(inventory.Rows) != 1 || inventory.Rows[0].Status != "AGREE" || len(inventory.Rows[0].Users) != 0 {
		t.Fatalf("over-budget user data changed the installer result: %+v", inventory.Dump)
	}
	if status, _ := summarizePackageUsers(inventory); status != "INCONCLUSIVE" {
		t.Fatalf("over-budget user comparison yielded %s", status)
	}
}
