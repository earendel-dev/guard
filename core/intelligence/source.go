// Package intelligence manages explicitly approved signed data sources, never executable updates.
package intelligence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/updates"
)

var sourceID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

type Endpoints struct {
	Metadata  string `json:"metadata"`
	Signature string `json:"signature"`
	Payload   string `json:"payload"`
}

// Descriptor cannot choose local paths, scripts or executable arguments.
type Descriptor struct {
	Schema              int        `json:"schema"`
	Kind                string     `json:"kind"`
	Component           string     `json:"component"`
	Publisher           string     `json:"publisher"`
	PublicKey           string     `json:"public_key"`
	Licenses            []string   `json:"licenses"`
	AgingHours          int        `json:"aging_hours"`
	StaleHours          int        `json:"stale_hours"`
	ExpiryHours         int        `json:"expiry_hours"`
	Remote              *Endpoints `json:"remote,omitempty"`
	LegacyIntervalHours int        `json:"interval_hours,omitempty"` // Read existing descriptors without scheduling refreshes.
}

type Proposal struct {
	Descriptor       Descriptor `json:"descriptor"`
	Fingerprint      string     `json:"fingerprint"`
	DescriptorSHA256 string     `json:"descriptor_sha256"`
}
type ManagedSource struct {
	Registry         database.RegistryEntry `json:"registry"`
	Licenses         []string               `json:"licenses"`
	Remote           *Endpoints             `json:"remote,omitempty"`
	ReviewedAt       time.Time              `json:"reviewed_at"`
	Fingerprint      string                 `json:"fingerprint"`
	DescriptorSHA256 string                 `json:"descriptor_sha256"`
}

func Review(data []byte) (Proposal, error) {
	var proposal Proposal
	if len(data) > 64<<10 {
		return proposal, errors.New("public source descriptor exceeds limit")
	}
	if err := uniqueFields(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})); err != nil {
		return proposal, err
	}
	decoder := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&proposal.Descriptor); err != nil {
		return proposal, errors.New("source descriptor invalid or contains unsupported fields")
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return proposal, errors.New("trailing source data rejected")
	}
	d := &proposal.Descriptor
	if d.Schema != 1 || d.Kind != "stix2-ioc" || !sourceID.MatchString(d.Component) || len(d.Publisher) == 0 || len(d.Publisher) > 256 || len(d.Licenses) == 0 || len(d.Licenses) > 32 || d.AgingHours <= 0 || d.StaleHours <= d.AgingHours || d.ExpiryHours <= d.StaleHours {
		return proposal, errors.New("source identity, kind, license or freshness policy invalid")
	}
	for _, license := range d.Licenses {
		if len(license) == 0 || len(license) > 256 || strings.TrimSpace(license) != license {
			return proposal, errors.New("source license policy invalid")
		}
		if !safeLabel(license) {
			return proposal, errors.New("unsafe license label")
		}
	}
	if !safeLabel(d.Publisher) {
		return proposal, errors.New("unsafe publisher label")
	}
	key, err := base64.StdEncoding.DecodeString(d.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return proposal, errors.New("source requires a separately reviewed Ed25519 public key")
	}
	if d.Remote != nil {
		remote := updates.RemoteSource{Component: d.Component, PublicKey: key, AllowedLicenses: d.Licenses, MetadataURL: d.Remote.Metadata, SignatureURL: d.Remote.Signature, PayloadURL: d.Remote.Payload}
		if err = updates.ValidateRemote(remote); err != nil {
			return proposal, err
		}
	}
	sum := sha256.Sum256(key)
	proposal.Fingerprint = hex.EncodeToString(sum[:])
	sum = sha256.Sum256(data)
	proposal.DescriptorSHA256 = hex.EncodeToString(sum[:])
	return proposal, nil
}

func safeLabel(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return false
		}
	}
	return strings.TrimSpace(value) == value
}

// uniqueFields rejects parser ambiguity in the owner-reviewed policy, including nested endpoints.
func uniqueFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > 32 {
			return errors.New("source descriptor nesting limit exceeded")
		}
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				key, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				if !ok || seen[name] {
					return errors.New("duplicate source descriptor field rejected")
				}
				seen[name] = true
				if err = value(depth + 1); err != nil {
					return err
				}
			}
		case '[':
			for decoder.More() {
				if err = value(depth + 1); err != nil {
					return err
				}
			}
		default:
			return errors.New("invalid descriptor structure")
		}
		_, err = decoder.Token()
		return err
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing source descriptor rejected")
	}
	return nil
}

func (s ManagedSource) RemoteSource() (updates.RemoteSource, error) {
	if s.Remote == nil {
		return updates.RemoteSource{}, errors.New("source has no approved network endpoints")
	}
	key, err := base64.StdEncoding.DecodeString(s.Registry.PublicKey)
	if err != nil {
		return updates.RemoteSource{}, err
	}
	remote := updates.RemoteSource{Component: s.Registry.Component, PublicKey: key, AllowedLicenses: append([]string(nil), s.Licenses...), MetadataURL: s.Remote.Metadata, SignatureURL: s.Remote.Signature, PayloadURL: s.Remote.Payload}
	return remote, updates.ValidateRemote(remote)
}
