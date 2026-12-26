package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Signed provenance already binds the oldest update to Source.Updated.
// Keep that date as the health input even when another collection is newer.
func describeCatalog(c *model.Check, review *database.IOCReview) {
	if review == nil || len(review.Collections) == 0 || review.Reviewed.IsZero() {
		return
	}
	oldest, latest := review.Collections[0].Updated, review.Collections[0].Updated
	for _, row := range review.Collections {
		if row.Updated.IsZero() || row.Updated.After(review.Reviewed) {
			return
		}
		if row.Updated.Before(oldest) {
			oldest = row.Updated
		}
		if row.Updated.After(latest) {
			latest = row.Updated
		}
	}
	if oldest.UTC().Format(time.DateOnly) != c.IndicatorDate {
		return
	}
	c.CatalogCollections = len(review.Collections)
	c.LatestIndicatorDate = latest.UTC().Format(time.DateOnly)
	c.CatalogReviewDate = review.Reviewed.UTC().Format(time.DateOnly)
	c.Reason += fmt.Sprintf(" Collection updates span %s to %s UTC across %d collections. Catalog reviewed %s UTC. The oldest update determines age.", c.IndicatorDate, c.LatestIndicatorDate, c.CatalogCollections, c.CatalogReviewDate)
}

// The scheduler's local receipt describes a past public-source check. It
// cannot renew, approve or activate a database, or change the case verdict.
func describeCatalogMatch(c *model.Check, config string, loaded database.VerifiedIOC, now time.Time) {
	review := loaded.Package.ReviewProvenance
	if !filepath.IsAbs(config) || review == nil || c.CatalogCollections == 0 ||
		c.CatalogCollections != len(review.Collections) || loaded.Activation.Sequence == 0 {
		return
	}
	b, err := integrity.ReadFileBounded(filepath.Join(filepath.Dir(config), "engine-maintenance-last.json"), 256<<10)
	var receipt struct {
		Catalog struct {
			Status      string    `json:"status"`
			Sequence    uint64    `json:"sequence"`
			Checked     time.Time `json:"checked_utc"`
			Collections int       `json:"checked_collections"`
			Digest      string    `json:"collection_sha256"`
		} `json:"mobile_catalog"`
	}
	if err != nil || json.Unmarshal(b, &receipt) != nil {
		return
	}
	step := receipt.Catalog
	if step.Status != "UP_TO_DATE" || step.Sequence != loaded.Activation.Sequence ||
		step.Collections != c.CatalogCollections || step.Checked.Before(review.Reviewed) ||
		step.Checked.After(now) || now.Sub(step.Checked) > 48*time.Hour {
		return
	}
	records := make([]string, 0, step.Collections)
	for _, row := range review.Collections {
		if strings.ContainsAny(row.Repository, " \t\n\r") {
			return
		}
		records = append(records, row.Repository+" "+row.Revision+" "+row.SHA256+"\n")
	}
	slices.Sort(records)
	if fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(records, "")))) != step.Digest {
		return
	}
	c.CatalogMatchedAt = step.Checked.UTC().Format(time.RFC3339)
	c.Reason += fmt.Sprintf(" Local maintenance reported that all %d collections and the public index matched the reviewed sources at %s. This comparison does not renew the indicators.", step.Collections, c.CatalogMatchedAt)
}
