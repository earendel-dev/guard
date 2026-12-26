package database

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/earendel-dev/guard/core/updates"
	"os"
	"path/filepath"
	"time"
)

// RegistryEntry records an explicitly reviewed source, publisher key and freshness policy.
// Each database CLI store currently has a separate root; keys never come from the package itself.
type RegistryEntry struct {
	Component   string   `json:"component"`
	Publisher   string   `json:"publisher"`
	PublicKey   string   `json:"public_key"`
	StoreRoot   string   `json:"store_root"`
	AgingHours  int      `json:"aging_hours"`
	StaleHours  int      `json:"stale_hours"`
	ExpiryHours int      `json:"expiry_hours"`
	Licenses    []string `json:"licenses,omitempty"`
}

// MaxIOCPackageBytes reserves 8 MiB of the 24 MiB worker request for observations.
const MaxIOCPackageBytes = 16 << 20

// IOCPackage wraps versioned source metadata and an opaque STIX2 bundle in the signed payload.
type IOCPackage struct {
	Schema           int             `json:"schema"`
	Source           Source          `json:"source"`
	Bundle           json.RawMessage `json:"bundle"`
	ReviewProvenance *IOCReview      `json:"review_provenance,omitempty"`
}

type IOCReview struct {
	Reviewed    time.Time       `json:"catalog_reviewed"`
	Collections []IOCCollection `json:"collections"`
}

type IOCCollection struct {
	Campaign   string    `json:"campaign"`
	Repository string    `json:"repository"`
	Revision   string    `json:"revision"`
	License    string    `json:"license"`
	SHA256     string    `json:"sha256"`
	Updated    time.Time `json:"last_indicator_update"`
	Indicators int       `json:"indicators"`
}

// VerifiedIOC retains the exact signed package for complete case export and reproducibility.
type VerifiedIOC struct {
	Package     IOCPackage
	Raw         []byte
	Activation  updates.Activation
	Health      string
	ObjectCount int
}

// LoadIOC verifies stored signatures, hashes, expiry and independently configured freshness policy.
func LoadIOC(ctx context.Context, entry RegistryEntry, now time.Time) (VerifiedIOC, error) {
	var result VerifiedIOC
	if !filepath.IsAbs(entry.StoreRoot) || entry.Component == "" || entry.Publisher == "" || entry.AgingHours <= 0 || entry.StaleHours <= entry.AgingHours || entry.ExpiryHours <= entry.StaleHours {
		return result, errors.New("database registry or freshness policy incomplete")
	}
	key, e := base64.StdEncoding.DecodeString(entry.PublicKey)
	if e != nil || len(key) != ed25519.PublicKeySize {
		return result, errors.New("database publisher key invalid")
	}
	if info, e := os.Lstat(filepath.Join(entry.StoreRoot, "state.json")); e != nil {
		return result, e
	} else if !info.Mode().IsRegular() {
		return result, errors.New("signed database store is missing or unsafe")
	}
	store, e := updates.OpenStore(ctx, entry.StoreRoot, map[string]ed25519.PublicKey{entry.Component: key})
	if e != nil {
		return result, e
	}
	active, raw, e := store.Current(ctx, entry.Component, now)
	if e != nil {
		return result, e
	}
	return ValidateIOC(entry, active, raw, now)
}

// ValidateIOC validates a candidate before activation and never accepts a payload's self-asserted trust flag.
func ValidateIOC(entry RegistryEntry, active updates.Activation, raw []byte, now time.Time) (VerifiedIOC, error) {
	var result VerifiedIOC
	if len(raw) > MaxIOCPackageBytes {
		return result, errors.New("IOC package exceeds 16 MiB limit")
	}
	if entry.Component == "" || entry.Publisher == "" || entry.AgingHours <= 0 || entry.StaleHours <= entry.AgingHours || entry.ExpiryHours <= entry.StaleHours {
		return result, errors.New("IOC registry policy invalid")
	}
	key, e := base64.StdEncoding.DecodeString(entry.PublicKey)
	if e != nil || len(key) != ed25519.PublicKeySize {
		return result, errors.New("IOC publisher key invalid")
	}
	key, e = updates.KeyForProof(key, entry.Component, active.Sequence, active.KeyProof)
	if e != nil {
		return result, e
	}
	verified, e := updates.Verify(active.Metadata, raw, active.Signature, key, entry.Component, 0, now)
	if e != nil {
		return result, e
	}
	if verified.Sequence != active.Sequence || verified.SHA256 != active.SHA256 {
		return result, errors.New("IOC candidate activation binding mismatch")
	}
	if len(raw) > MaxIOCPackageBytes {
		return result, errors.New("IOC package exceeds 16 MiB limit")
	}
	var pack IOCPackage
	if e = json.Unmarshal(raw, &pack); e != nil {
		return result, e
	}
	var metadata updates.Metadata
	if e = json.Unmarshal(active.Metadata, &metadata); e != nil {
		return result, e
	}
	if pack.Schema != 1 || pack.Source.ID != entry.Component || pack.Source.Publisher != entry.Publisher || pack.Source.License != metadata.License || !json.Valid(pack.Bundle) {
		return result, errors.New("database source identity, license or schema mismatch")
	}
	var shape struct {
		Type    string            `json:"type"`
		Objects []json.RawMessage `json:"objects"`
	}
	if json.Unmarshal(pack.Bundle, &shape) != nil || shape.Type != "bundle" || shape.Objects == nil || len(shape.Objects) > 100000 {
		return result, errors.New("IOC payload must contain a bounded STIX bundle object inventory")
	}
	if !validIOCReview(pack.ReviewProvenance, pack.Source.Updated, now) {
		return result, errors.New("IOC review provenance or collection dates are invalid")
	}
	if len(entry.Licenses) > 0 {
		allowed := false
		for _, license := range entry.Licenses {
			if license == pack.Source.License {
				allowed = true
			}
		}
		if !allowed {
			return result, errors.New("IOC source license is not approved")
		}
	}
	// A signed payload cannot assert its own verification outcome or override local freshness windows.
	pack.Source.SignatureValid = true
	pack.Source.AgingHours = entry.AgingHours
	pack.Source.StaleHours = entry.StaleHours
	pack.Source.ExpiryHours = entry.ExpiryHours
	pack.Source.UpdateFailed = false
	health := Health(pack.Source, pack.Bundle, now)
	result = VerifiedIOC{Package: pack, Raw: raw, Activation: active, Health: health, ObjectCount: len(shape.Objects)}
	switch health {
	case "CURRENT", "AGING", "STALE":
		return result, nil
	case "EXPIRED":
		return result, fmt.Errorf("IOC snapshot is outside its freshness window: %w", updates.ErrExpired)
	default:
		return result, errors.New("database health blocks analysis: " + health)
	}
}

func validIOCReview(review *IOCReview, sourceUpdated, now time.Time) bool {
	// Prior packages may include a historical provenance object with other fields.
	if review == nil || review.Collections == nil && review.Reviewed.IsZero() {
		return true
	}
	if len(review.Collections) == 0 || len(review.Collections) > 32 || review.Reviewed.IsZero() || review.Reviewed.After(now) {
		return false
	}
	oldest := review.Reviewed
	for _, row := range review.Collections {
		if row.Campaign == "" || len(row.Campaign) > 160 || row.Repository == "" || len(row.Repository) > 160 ||
			row.License == "" || len(row.License) > 96 || len(row.Revision) != 40 || len(row.SHA256) != 64 ||
			row.Updated.IsZero() || row.Updated.After(review.Reviewed) || row.Indicators <= 0 || row.Indicators > 100000 {
			return false
		}
		if _, err := hex.DecodeString(row.Revision); err != nil {
			return false
		}
		if _, err := hex.DecodeString(row.SHA256); err != nil {
			return false
		}
		if row.Updated.Before(oldest) {
			oldest = row.Updated
		}
	}
	return sourceUpdated.Equal(oldest)
}
