package database

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

// TestHealth ensures incomplete or invalid sources never appear current.
func TestHealth(t *testing.T) {
	now := time.Now()
	data := []byte("db")
	hash := sha256.Sum256(data)
	base := Source{ID: "test", Publisher: "test", Version: "1", License: "CC0", SHA256: hex.EncodeToString(hash[:]), Updated: now, AgingHours: 12, StaleHours: 24, ExpiryHours: 48, SignatureValid: true}
	for _, item := range []struct {
		hours int
		want  string
	}{{0, "CURRENT"}, {12, "AGING"}, {24, "STALE"}, {48, "EXPIRED"}} {
		s := base
		s.Updated = now.Add(-time.Duration(item.hours) * time.Hour)
		if got := Health(s, data, now); got != item.want {
			t.Fatal(got)
		}
	}
	if Health(Source{}, data, now) != "UNKNOWN" {
		t.Fatal("unknown source current")
	}
	s := base
	s.SignatureValid = false
	if Health(s, data, now) != "SIGNATURE_INVALID" {
		t.Fatal("invalid signature")
	}
	if Health(base, []byte("corrupt"), now) != "INTEGRITY_FAILED" {
		t.Fatal("corruption missed")
	}
	s = base
	s.UpdateFailed = true
	if Health(s, data, now) != "UPDATE_FAILED" {
		t.Fatal("update failure missed")
	}
}
