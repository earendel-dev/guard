package modules

import (
	"strings"
	"testing"
)

func TestIOSBackupCoverageRejectsContradictoryOrMissingReferences(t *testing.T) {
	allowed := map[string]bool{"info": true, "manifest": true, "database": true, "present": true, "extra": true, "ios.import.json": true}
	fresh := func() MVTResponse {
		return MVTResponse{Executed: true, Backup: &IOSBackupSummary{Schema: 1, ManifestAssessed: true, Status: "PARTIAL", SnapshotState: "finished", ControlArtifacts: map[string]string{"Info.plist": "info", "Manifest.plist": "manifest", "Manifest.db": "database"}, ManifestRecords: []IOSBackupRecord{{FileID: strings.Repeat("a", 40), Domain: "HomeDomain", RelativePath: "Library/example.dat", Flags: 1, Status: "PRESENT", Artifact: "present"}, {FileID: strings.Repeat("b", 40), Domain: "HomeDomain", RelativePath: "Library/missing.dat", Flags: 1, Status: "MISSING"}}, MissingFiles: 1, UnlistedArtifacts: []string{"extra"}}}
	}
	if err := ValidateIOSBackupSummary(fresh(), allowed); err != nil {
		t.Fatal(err)
	}
	metadata := fresh()
	metadata.Mode, metadata.Executed = iosBackupMetadataMode, false
	if err := ValidateIOSBackupSummary(metadata, allowed); err != nil {
		t.Fatal(err)
	}
	metadata.Outputs = map[string]string{"alerts.json": "[]"}
	if err := ValidateIOSBackupSummary(metadata, allowed); err == nil {
		t.Fatal("metadata mode accepted engine output")
	}
	for _, mutate := range []func(*MVTResponse){
		func(r *MVTResponse) { r.Backup.Encrypted = true },
		func(r *MVTResponse) { r.Executed = false },
		func(r *MVTResponse) { r.Backup.ManifestAssessed = false },
		func(r *MVTResponse) { r.Backup.MissingFiles = 0 },
		func(r *MVTResponse) { r.Backup.ManifestRecords[0].Artifact = "outside-case" },
		func(r *MVTResponse) { r.Backup.ManifestRecords[0].Artifact = "ios.import.json" },
		func(r *MVTResponse) { r.Backup.ManifestRecords[1].FileID = strings.Repeat("a", 40) },
		func(r *MVTResponse) { r.Backup.UnlistedArtifacts = nil },
		func(r *MVTResponse) { r.Backup.UnlistedArtifacts = []string{"present"} },
		func(r *MVTResponse) { r.Backup.ControlArtifacts["Info.plist"] = "database" },
	} {
		r := fresh()
		mutate(&r)
		if err := ValidateIOSBackupSummary(r, allowed); err == nil {
			t.Fatal("false backup coverage accepted", r.Backup)
		}
	}
}
