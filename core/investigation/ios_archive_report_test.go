package investigation

import (
	"reflect"
	"testing"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/model"
)

func TestSavedIOSArchiveScopeKeepsPartialExtractionVisible(t *testing.T) {
	imported := acquisition.Import{
		Files: []acquisition.ImportedFile{
			{Path: "private/history.db", ArchivePath: "/export/private/history.db", Status: "PRESERVED"},
			{Path: "private/usage.db", Status: "NOT_IMPORTED"},
		},
		IOSZIPProjection: &acquisition.IOSZIPScope{Skipped: []acquisition.IOSZIPSkipped{
			{Path: "private/sms.db", Reason: "MEMBER_EXCEEDS_LIMIT"},
		}},
	}
	want := &model.SavedArchiveScope{
		Files: []model.SavedArchiveFile{
			{Path: "/export/private/history.db", Preserved: true},
			{Path: "private/usage.db"},
			{Path: "private/sms.db", SkipReason: "MEMBER_EXCEEDS_LIMIT"},
		},
	}
	if got := savedIOSArchiveScope(imported); !reflect.DeepEqual(got, want) {
		t.Fatalf("scope = %+v, want %+v", got, want)
	}
}
