//go:build desktop

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNativeDialogLabels(t *testing.T) {
	keys := strings.Fields(`
		backupSelect diskImageSelect selectCase selectPendingCase selectKey ownerKey
		selectAndroidQF selectAndroidQFArchive androidQFArchiveFilter
		importBugreport androidBugreportArchiveFilter importIntrusionLogs androidIntrusionArchiveFilter
		selectIOSBackup selectIOSArchive iosBackupArchiveFilter iosFilesystemFolder iosFilesystemZIP backupSamsungImport importSamsungZIP chooseApplicationUpdate analyzeDiskImage
		recoveryDestination backupDelete backupDeleteConfirm
		selectSource sourceDescriptor selectSourceMetadata selectSourcePayload selectSourceSignature
		exportLogCase encryptedCaseArchive caseExportDestination caseExportContents reportCase aiSummaryExport
	`)
	for _, language := range []string{"en", "zh", "ru", "fa"} {
		data, err := dialogLocales.ReadFile("ui/src/locales/" + language + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var labels map[string]string
		if err := json.Unmarshal(data, &labels); err != nil {
			t.Fatal(err)
		}
		for _, key := range keys {
			if strings.TrimSpace(labels[key]) == "" || dialogText(language, key) != labels[key] {
				t.Errorf("missing native label %s/%s", language, key)
			}
		}
	}
	if dialogText("../../unexpected", "selectCase") != dialogText("en", "selectCase") {
		t.Fatal("untrusted locale did not fall back")
	}
}
