package investigation

import (
	"encoding/json"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/model"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCatalogReviewNeverRenewsIndicators(t *testing.T) {
	date := func(s string) time.Time {
		v, e := time.Parse(time.DateOnly, s)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	r := &database.IOCReview{Reviewed: date("2026-12-13"), Collections: []database.IOCCollection{{Updated: date("2026-12-03")}, {Updated: date("2022-06-23")}}}
	c := model.Check{IndicatorDate: "2022-06-23", ReasonCode: "STALE", Status: "PARTIAL"}
	describeCatalog(&c, r)
	if c.Status != "PARTIAL" || c.ReasonCode != "STALE" || c.IndicatorDate != "2022-06-23" || c.LatestIndicatorDate != "2026-12-03" || c.CatalogCollections != 2 || c.CatalogReviewDate != "2026-12-13" {
		t.Fatal(c)
	}
	for _, bad := range []*database.IOCReview{nil, {}, r} {
		other := model.Check{IndicatorDate: "2025-01-01"}
		describeCatalog(&other, bad)
		if other.CatalogCollections != 0 {
			t.Fatal("unbound catalog dates")
		}
	}
}

func TestLocalCatalogReceiptRequiresSameSignedCollections(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	updated := now.Add(-400 * 24 * time.Hour)
	var loaded database.VerifiedIOC
	loaded.Activation.Sequence = 123
	loaded.Package.Source.Updated = updated
	loaded.Package.ReviewProvenance = &database.IOCReview{Reviewed: now.Add(-72 * time.Hour), Collections: []database.IOCCollection{{Updated: updated, Repository: "repo/x", Revision: strings.Repeat("a", 40), SHA256: strings.Repeat("b", 64)}}}
	root := t.TempDir()
	for _, tc := range []string{"matched", "unknown", "future", "old", "wrong count", "wrong sequence", "unrelated", "corrupt"} {
		t.Run(tc, func(t *testing.T) {
			c := model.Check{ReasonCode: "STALE", Status: "PARTIAL", IndicatorDate: updated.Format(time.DateOnly)}
			describeCatalog(&c, loaded.Package.ReviewProvenance)
			stage := map[string]any{"status": "UP_TO_DATE", "collection_sha256": "8dbf3eb2109c226661f7e350c3c8038beb53b8c87dc36a295327bb2b5753fa9d", "checked_utc": now.Add(-time.Hour), "checked_collections": 1, "sequence": 123}
			switch tc {
			case "unknown":
				stage["status"] = "REVIEW_REQUIRED"
			case "old":
				stage["checked_utc"] = now.Add(-49 * time.Hour)
			case "future":
				stage["checked_utc"] = now.Add(time.Minute)
			case "wrong count":
				stage["checked_collections"] = 2
			case "wrong sequence":
				stage["sequence"] = 124
			case "unrelated":
				stage["collection_sha256"] = strings.Repeat("0", 64)
			}
			data, _ := json.Marshal(map[string]any{"mobile_catalog": stage})
			if tc == "corrupt" {
				data = []byte("{")
			}
			if err := os.WriteFile(filepath.Join(root, "engine-maintenance-last.json"), data, 0600); err != nil {
				t.Fatal(err)
			}
			describeCatalogMatch(&c, filepath.Join(root, "config.json"), loaded, now)
			catalog := catalogReadiness(filepath.Join(root, "config.json"), loaded, now)
			if catalog == nil || catalog.Collections != 1 || catalog.Oldest != c.IndicatorDate || catalog.MatchedAt != c.CatalogMatchedAt {
				t.Fatal(catalog)
			}
			if (tc == "matched") != (c.CatalogMatchedAt != "") || c.Status != "PARTIAL" || c.ReasonCode != "STALE" || c.IndicatorDate != updated.Format(time.DateOnly) {
				t.Fatal(c)
			}
		})
	}
}
