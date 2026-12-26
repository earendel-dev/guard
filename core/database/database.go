// Package database evaluates source-specific offline intelligence health.
package database

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Source records the provenance required before a database can be used.
type Source struct {
	ID             string    `json:"id"`
	Publisher      string    `json:"publisher"`
	Version        string    `json:"version"`
	License        string    `json:"license"`
	SHA256         string    `json:"sha256"`
	Updated        time.Time `json:"updated"`
	AgingHours     int       `json:"aging_hours"`
	StaleHours     int       `json:"stale_hours"`
	ExpiryHours    int       `json:"expiry_hours"`
	SignatureValid bool      `json:"signature_valid"`
	UpdateFailed   bool      `json:"update_failed"`
}

// Health returns UNKNOWN for incomplete provenance rather than claiming freshness.
func Health(s Source, data []byte, now time.Time) string {
	if len(data) == 0 || s.ID == "" || s.Publisher == "" || s.License == "" || s.Version == "" || s.Updated.IsZero() || s.AgingHours <= 0 || s.StaleHours <= s.AgingHours || s.ExpiryHours <= s.StaleHours || s.Updated.After(now) {
		return "UNKNOWN"
	}
	h := sha256.Sum256(data)
	if hex.EncodeToString(h[:]) != s.SHA256 {
		return "INTEGRITY_FAILED"
	}
	if !s.SignatureValid {
		return "SIGNATURE_INVALID"
	}
	if s.UpdateFailed {
		return "UPDATE_FAILED"
	}
	age := now.Sub(s.Updated).Hours()
	if age >= float64(s.ExpiryHours) {
		return "EXPIRED"
	}
	if age >= float64(s.StaleHours) {
		return "STALE"
	}
	if age >= float64(s.AgingHours) {
		return "AGING"
	}
	return "CURRENT"
}
