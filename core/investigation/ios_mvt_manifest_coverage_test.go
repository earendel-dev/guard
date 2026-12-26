package investigation

import (
	"testing"

	"github.com/earendel-dev/guard/core/modules"
)

func TestIOSMVTManifestCoverageDistinguishesDisagreements(t *testing.T) {
	expected := map[string]modules.IOSBackupRecord{
		"a": {FileID: "a", Domain: "HomeDomain", RelativePath: "Library/example", Flags: 1, Status: "PRESENT"},
		"b": {FileID: "b", Domain: "HomeDomain", RelativePath: "Library/missing", Flags: 1, Status: "MISSING"},
		"c": {FileID: "c", Domain: "HomeDomain", RelativePath: "", Flags: 2, Status: "NOT_REGULAR_FILE"},
	}
	const a = `{"file_id":"a","domain":"HomeDomain","relative_path":"Library/example","flags":1}`
	const b = `{"file_id":"b","domain":"HomeDomain","relative_path":"Library/missing","flags":1,"missing":true}`
	const c = `{"file_id":"c","domain":"HomeDomain","relative_path":"","flags":2}`
	const extra = `{"file_id":"unlisted","domain":"HomeDomain","relative_path":"Library","flags":2}`
	for _, tc := range []struct {
		name, data, status                   string
		reported, agreed, omitted, different int
		unexpected, duplicates               int
	}{
		{name: "missing output", status: "OUTPUT_MISSING", reported: -1},
		{name: "null output", data: "null", status: "OUTPUT_INVALID", reported: -1},
		{name: "explicit empty output", data: "[]", status: "DIFFERS", omitted: 3},
		{name: "matching reordered rows", data: "[" + c + "," + a + "," + b + "]", status: "AGREES", reported: 3, agreed: 3},
		{name: "omitted row", data: "[" + a + "," + b + "]", status: "DIFFERS", reported: 2, agreed: 2, omitted: 1},
		{name: "wrong presence", data: "[" + a + "," + c + `,{"file_id":"b","domain":"HomeDomain","relative_path":"Library/missing","flags":1}]`,
			status: "DIFFERS", reported: 3, agreed: 2, different: 1},
		{name: "repeated identity", data: "[" + a + "," + a + "," + b + "," + c + "]", status: "DIFFERS", reported: 4, agreed: 2, duplicates: 1},
		{name: "unexpected identity", data: "[" + a + "," + b + "," + c + "," + extra + "]", status: "DIFFERS", reported: 4, agreed: 3, unexpected: 1},
		{name: "missing path field", data: `[{"file_id":"c","domain":"HomeDomain","flags":2}]`, status: "OUTPUT_INVALID", reported: -1},
		{name: "null presence claim", data: `[{"file_id":"c","domain":"HomeDomain","relative_path":"","flags":2,"missing":null}]`, status: "OUTPUT_INVALID", reported: -1},
		{name: "duplicate flags", data: `[{"file_id":"c","domain":"HomeDomain","relative_path":"","flags":1,"flags":2}]`, status: "OUTPUT_INVALID", reported: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outputs := map[string]string{}
			if tc.data != "" {
				outputs["manifest.json"] = tc.data
			}
			got := compareIOSMVTManifest(expected, outputs)
			reported := -1
			if got.Reported != nil {
				reported = *got.Reported
			}
			if got.Expected != 3 || got.Status != tc.status || reported != tc.reported ||
				got.Agreed != tc.agreed || got.Omitted != tc.omitted || got.Different != tc.different ||
				got.Unexpected != tc.unexpected || got.DuplicateIDs != tc.duplicates {
				t.Fatalf("unexpected comparison: %+v (reported %d)", got, reported)
			}
		})
	}
}

func TestIOSProfileRecords(t *testing.T) {
	rows := map[string]modules.IOSBackupRecord{
		"b":     {FileID: "b", RelativePath: "Downloads/one.MOBILECONFIG", Flags: 1, Status: "MISSING"},
		"a":     {FileID: "a", RelativePath: "Library/ConfigurationProfiles/a", Flags: 1, Status: "PRESENT"},
		"c":     {FileID: "c", RelativePath: "Library/Managed Preferences/test.plist", Flags: 1, Status: "PRESENT"},
		"link":  {RelativePath: "link.mobileconfig", Flags: 4},
		"other": {RelativePath: "filename.mobileconfig.backup", Flags: 1},
	}
	got := iosManagedRecords(rows)
	if len(got) != 3 || got[0].FileID != "a" || got[1].Status != "MISSING" {
		t.Fatal("profile coverage lost")
	}
}
