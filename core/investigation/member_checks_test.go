package investigation

import (
	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/model"
	"testing"
)

func TestSupplementalChecksAreNotScannerCompletions(t *testing.T) {
	rows := make([]importedScan, 2)
	for i, m := range []*acquisition.APKMemberCheck{{Entries: 10, Verified: 10}, {Entries: 4, Verified: 2, Reason: "MEMBER_INTEGRITY"}} {
		rows[i].recordOutcome(engines.ArtifactScan{Status: "PARTIAL", BytecodeTimeout: true, ArchiveCoverage: &engines.ArchiveCoverage{Members: m}}, "", "clamav")
		if rows[i].ReasonCode != "CLAMAV_BYTECODE_TIMEOUT" || rows[i].Status != "PARTIAL" || rows[i].Members != m {
			t.Fatal(rows[i])
		}
	}
	c := model.Check{Tool: "clamav", Status: "PARTIAL", Scanner: &model.ScannerCoverage{Eligible: 3, Completed: 1, Limited: 2}}
	recordMemberChecks(&c, rows)
	if c.Status != "PARTIAL" || c.Scanner.Limited != 2 || c.Scanner.Completed != 1 || c.Scanner.ArchivesChecked != 2 || c.Scanner.ArchivesConsistent != 1 || c.Scanner.VerifiedMembers != 12 {
		t.Fatal(c.Scanner)
	}
}
