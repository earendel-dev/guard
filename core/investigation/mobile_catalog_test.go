package investigation

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestMobileCatalogExactOnly(t *testing.T) {
	if len(mobileHashes) != 69 {
		t.Fatal("unexpected mobile catalog size")
	}
	for hash, group := range mobileHashes {
		if _, err := hex.DecodeString(hash); err != nil || len(hash) != 64 {
			t.Fatal("digest")
		}
		matches := mobileFileMatches(map[string]string{"clean.apk": strings.Repeat("0", 64), "test.apk": hash, "partial.apk": hash[:60]})
		if len(matches) != 1 || matches[0].Artifact != "test.apk" || !strings.Contains(matches[0].Detail, group+"/samples.sha256") {
			t.Fatal(group)
		}
	}
}
