package intelligence

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/updates"
)

type UpdateStatus struct {
	Schema                 int       `json:"schema"`
	CheckedAt              time.Time `json:"checked_at"`
	Status                 string    `json:"status"`
	Sequence               uint64    `json:"sequence"`
	Message                string    `json:"message"`
	Transport              string    `json:"transport,omitempty"`
	LastSuccessfulInstall  time.Time `json:"last_successful_install,omitempty"`
	LastSuccessfulDownload time.Time `json:"last_successful_download,omitempty"`
	LastFailedUpdate       time.Time `json:"last_failed_update,omitempty"`
}

type Health struct {
	ActiveSignerFingerprint   string              `json:"active_signer_fingerprint,omitempty"`
	CurrentSigningFingerprint string              `json:"current_signing_fingerprint,omitempty"`
	KeyGeneration             int                 `json:"key_generation,omitempty"`
	Component                 string              `json:"component"`
	Publisher                 string              `json:"publisher"`
	Fingerprint               string              `json:"fingerprint"`
	DataHealth                string              `json:"data_health"`
	Version                   string              `json:"version"`
	Sequence                  uint64              `json:"sequence"`
	LastUpdate                UpdateStatus        `json:"last_update"`
	Active                    bool                `json:"active"`
	PayloadSHA256             string              `json:"payload_sha256"`
	License                   string              `json:"license"`
	ApprovedLicenses          []string            `json:"approved_licenses"`
	AgingHours                int                 `json:"aging_hours"`
	StaleHours                int                 `json:"stale_hours"`
	ExpiryHours               int                 `json:"expiry_hours"`
	BundleObjects             *int                `json:"bundle_objects,omitempty"`
	SignatureStatus           string              `json:"signature_status"`
	SourceUpdated             time.Time           `json:"source_updated,omitempty"`
	CatalogReview             *database.IOCReview `json:"catalog_review,omitempty"`
	MetadataExpires           time.Time           `json:"metadata_expires,omitempty"`
	LastIntegrityVerification time.Time           `json:"last_integrity_verification,omitempty"`
	RemoteAvailable           bool                `json:"remote_available"`
}

type Downloader interface {
	FetchMetadata(context.Context, updates.RemoteSource, uint64, time.Time) (updates.Download, error)
	FetchPayload(context.Context, updates.RemoteSource, updates.Download, uint64, time.Time) (updates.Download, error)
}

func Open(ctx context.Context, source ManagedSource) (*updates.Store, error) {
	key, err := base64.StdEncoding.DecodeString(source.Registry.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || len(source.Licenses) == 0 {
		return nil, errors.New("approved source identity/license policy missing")
	}
	return updates.OpenStore(ctx, source.Registry.StoreRoot, map[string]ed25519.PublicKey{source.Registry.Component: key})
}

func Probe(ctx context.Context, source ManagedSource, now time.Time) Health {
	health := Health{
		Component: source.Registry.Component, Publisher: source.Registry.Publisher,
		Fingerprint: source.Fingerprint, DataHealth: "NOT_AVAILABLE", SignatureStatus: "UNKNOWN",
		RemoteAvailable:  source.Remote != nil,
		ApprovedLicenses: append([]string(nil), source.Licenses...),
		AgingHours:       source.Registry.AgingHours, StaleHours: source.Registry.StaleHours, ExpiryHours: source.Registry.ExpiryHours,
	}
	loaded, err := database.LoadIOC(ctx, source.Registry, now)
	if err == nil {
		health.DataHealth = loaded.Health
		health.Version = loaded.Package.Source.Version
		health.Sequence = loaded.Activation.Sequence
		health.PayloadSHA256 = loaded.Activation.SHA256
		health.License = loaded.Package.Source.License
		health.BundleObjects = &loaded.ObjectCount
		health.SourceUpdated = loaded.Package.Source.Updated
		if review := loaded.Package.ReviewProvenance; review != nil && len(review.Collections) > 0 {
			health.CatalogReview = review
		}
		health.SignatureStatus = "VERIFIED"
		anchor, _ := base64.StdEncoding.DecodeString(source.Registry.PublicKey)
		if signer, e := updates.KeyForProof(anchor, source.Registry.Component, loaded.Activation.Sequence, loaded.Activation.KeyProof); e == nil {
			health.ActiveSignerFingerprint = updates.KeyFingerprint(signer)
		}
		if signer, e := updates.KeyForProof(anchor, source.Registry.Component, 0, loaded.Activation.KeyProof); e == nil {
			health.CurrentSigningFingerprint = updates.KeyFingerprint(signer)
			health.KeyGeneration = len(loaded.Activation.KeyProof)
		}
		health.LastIntegrityVerification = now
		var metadata updates.Metadata
		if json.Unmarshal(loaded.Activation.Metadata, &metadata) == nil {
			health.MetadataExpires = metadata.Expires
		}
	} else if errors.Is(err, updates.ErrExpired) {
		health.DataHealth = "EXPIRED"
	} else if errors.Is(err, updates.ErrSignature) {
		health.DataHealth = "SIGNATURE_INVALID"
		health.SignatureStatus = "INVALID"
	} else if errors.Is(err, updates.ErrIntegrity) {
		health.DataHealth = "INTEGRITY_FAILED"
	} else if os.IsNotExist(err) {
		health.DataHealth = "NOT_AVAILABLE"
	} else if loaded.Health == "EXPIRED" || loaded.Health == "INTEGRITY_FAILED" || loaded.Health == "SIGNATURE_INVALID" || loaded.Health == "UNKNOWN" {
		health.DataHealth = loaded.Health
	} else {
		health.DataHealth = "BLOCKED"
	}
	if data, err := integrity.ReadFileBounded(filepath.Join(source.Registry.StoreRoot, "last-update.json"), 64<<10); err == nil {
		var status UpdateStatus
		if json.Unmarshal(data, &status) == nil && status.Schema == 1 {
			health.LastUpdate = status
		}
	}
	return health
}

func record(ctx context.Context, source ManagedSource, status UpdateStatus) error {
	path := filepath.Join(source.Registry.StoreRoot, "last-update.json")
	var lastError error
	for range 4 {
		if err := ctx.Err(); err != nil {
			return err
		}
		var previous UpdateStatus
		var expected string
		raw, err := integrity.ReadFileBounded(path, 64<<10)
		if err == nil {
			sum := sha256.Sum256(raw)
			expected = hex.EncodeToString(sum[:])
			if json.Unmarshal(raw, &previous) != nil || previous.Schema != 1 {
				previous = UpdateStatus{}
			}
		} else if !os.IsNotExist(err) {
			lastError = err
			continue
		}
		data, err := json.Marshal(mergeUpdateHistory(previous, status))
		if err != nil {
			return err
		}
		_, err = configuration.Save(ctx, path, data, expected)
		if !errors.Is(err, configuration.ErrConflict) {
			return err
		}
		lastError = err
	}
	return lastError
}

func mergeUpdateHistory(previous, event UpdateStatus) UpdateStatus {
	status := event
	if previous.CheckedAt.After(event.CheckedAt) ||
		(previous.CheckedAt.Equal(event.CheckedAt) && event.Status == "CHECKING" && previous.Status != "") {
		status = previous
	}
	status.Schema = 1
	status.LastSuccessfulInstall = previous.LastSuccessfulInstall
	status.LastSuccessfulDownload = previous.LastSuccessfulDownload
	status.LastFailedUpdate = previous.LastFailedUpdate
	if event.Status == "UPDATED" {
		if event.CheckedAt.After(status.LastSuccessfulInstall) {
			status.LastSuccessfulInstall = event.CheckedAt
		}
		if event.Transport == "HTTPS" && event.CheckedAt.After(status.LastSuccessfulDownload) {
			status.LastSuccessfulDownload = event.CheckedAt
		}
	}
	if event.Status == "UPDATE_FAILED" && event.CheckedAt.After(status.LastFailedUpdate) {
		status.LastFailedUpdate = event.CheckedAt
	}
	return status
}

// Install authenticates and validates the entire IOC package before advancing persistent source state.
func Install(ctx context.Context, source ManagedSource, metadata, payload, signature []byte, now time.Time) (updates.Activation, error) {
	var empty updates.Activation
	store, err := Open(ctx, source)
	if err != nil {
		return empty, err
	}
	latest, err := store.Latest(ctx, source.Registry.Component)
	if err != nil && !os.IsNotExist(err) {
		return empty, err
	}
	key, proof, err := store.SigningIdentity(ctx, source.Registry.Component)
	if err != nil {
		return empty, err
	}
	verified, err := updates.Verify(metadata, payload, signature, key, source.Registry.Component, latest.Sequence, now)
	if err != nil {
		return empty, err
	}
	if !slices.Contains(source.Licenses, verified.License) {
		return empty, errors.New("IOC package license is not approved")
	}
	active := updates.Activation{Sequence: verified.Sequence, SHA256: verified.SHA256, Metadata: metadata, Signature: signature, KeyProof: proof}
	if _, err = database.ValidateIOC(source.Registry, active, payload, now); err != nil {
		return empty, err
	}
	return store.Install(ctx, source.Registry.Component, metadata, payload, signature, time.Now().UTC())
}

// Refresh downloads only registered endpoints and preserves every old verified source on failure.
func Refresh(ctx context.Context, source ManagedSource, fetcher Downloader, now time.Time) (UpdateStatus, error) {
	return RefreshWithActivationCheck(ctx, source, fetcher, now, nil)
}

// RefreshWithActivationCheck can recheck the owner's local integrity policy
// once the network transfer completes and before installation begins.
func RefreshWithActivationCheck(ctx context.Context, source ManagedSource, fetcher Downloader, now time.Time, check func() error) (UpdateStatus, error) {
	status := UpdateStatus{Schema: 1, CheckedAt: now, Status: "UPDATE_FAILED", Transport: "HTTPS", Message: "Update failed; previous verified data retained"}
	remote, err := source.RemoteSource()
	if err != nil {
		return status, err
	}
	store, err := Open(ctx, source)
	if err != nil {
		return status, err
	}
	if err = record(ctx, source, UpdateStatus{CheckedAt: now, Status: "CHECKING", Message: "Checking approved signed metadata"}); err != nil {
		return status, err
	}
	work := func() error {
		signingKey, _, e := store.SigningIdentity(ctx, source.Registry.Component)
		if e != nil {
			return e
		}
		remote.PublicKey = signingKey
		latest, e := store.Latest(ctx, source.Registry.Component)
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		head, e := fetcher.FetchMetadata(ctx, remote, 0, time.Now().UTC())
		if e != nil {
			return e
		}
		metadata, signature := bytes.Clone(head.Metadata), bytes.Clone(head.Signature)
		head.Verified, e = updates.VerifyMetadata(metadata, signature, remote.PublicKey, remote.Component, 0, time.Now().UTC())
		if e != nil {
			return e
		}
		if !slices.Contains(source.Licenses, head.Verified.License) {
			return errors.New("IOC package license is not approved")
		}
		if head.Verified.Sequence == latest.Sequence && bytes.Equal(metadata, latest.Metadata) && bytes.Equal(signature, latest.Signature) {
			if _, e = database.LoadIOC(ctx, source.Registry, time.Now().UTC()); e != nil {
				return e
			}
			status.Status = "UP_TO_DATE"
			status.Sequence = latest.Sequence
			status.Message = "Current signed source is already active; payload not downloaded"
			return nil
		}
		if head.Verified.Sequence <= latest.Sequence {
			return updates.ErrRollback
		}
		download, e := fetcher.FetchPayload(ctx, remote, head, latest.Sequence, time.Now().UTC())
		if e != nil {
			return e
		}
		if check != nil {
			if e = check(); e != nil {
				return e
			}
		}
		active, e := Install(ctx, source, metadata, download.Payload, signature, time.Now().UTC())
		if e != nil {
			return e
		}
		status.Status = "UPDATED"
		status.Sequence = active.Sequence
		status.Message = "Verified IOC data activated atomically; no executable code installed"
		return nil
	}
	err = work()
	// Retain outcome even if the network operation was cancelled. This writes only a bounded public-source log.
	logContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if logError := record(logContext, source, status); logError != nil {
		return status, logError
	}
	return status, err
}

func InstallFiles(ctx context.Context, source ManagedSource, metadataPath, payloadPath, signaturePath string) (UpdateStatus, error) {
	if _, err := Open(ctx, source); err != nil {
		return UpdateStatus{}, err
	}
	status, err := installFiles(ctx, source, metadataPath, payloadPath, signaturePath)
	logContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if logError := record(logContext, source, status); logError != nil {
		return status, logError
	}
	return status, err
}

func installFiles(ctx context.Context, source ManagedSource, metadataPath, payloadPath, signaturePath string) (UpdateStatus, error) {
	status := UpdateStatus{Schema: 1, CheckedAt: time.Now().UTC(), Status: "UPDATE_FAILED", Transport: "OFFLINE", Message: "Offline installation rejected; previous verified source retained"}
	metadata, err := integrity.ReadFileBounded(metadataPath, 64<<10)
	if err != nil {
		return status, err
	}
	payload, err := integrity.ReadFileBounded(payloadPath, database.MaxIOCPackageBytes)
	if err != nil {
		return status, err
	}
	encoded, err := integrity.ReadFileBounded(signaturePath, 4096)
	if err != nil {
		return status, err
	}
	signature, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(encoded)))
	if err != nil {
		return status, errors.New("invalid offline signature encoding")
	}
	active, err := Install(ctx, source, metadata, payload, signature, time.Now().UTC())
	if err == nil {
		status.Status = "UPDATED"
		status.Sequence = active.Sequence
		status.Message = "Signed offline IOC package activated"
	}
	return status, err
}

// RefreshInbox consumes only locally delivered signed data for an existing
// offline registration. A missing inbox preserves the offline-only status.
func RefreshInbox(ctx context.Context, source ManagedSource, check func() error) (UpdateStatus, error) {
	return RefreshDirectory(ctx, source, check, filepath.Join(source.Registry.StoreRoot, "incoming"))
}

// RefreshDirectory verifies a fixed offline delivery against the already enrolled authority.
func RefreshDirectory(ctx context.Context, source ManagedSource, check func() error, dir string) (UpdateStatus, error) {
	result := UpdateStatus{Schema: 1, CheckedAt: time.Now().UTC(), Transport: "OFFLINE", Status: "NO_APPROVED_REMOTE"}
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return result, nil
	}
	result.Status = "UPDATE_FAILED"
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir || !filepath.IsAbs(dir) || source.Remote != nil {
		return result, errors.New("invalid offline source inbox")
	}
	store, err := Open(ctx, source)
	if err != nil {
		return result, err
	}
	apply := func() error {
		read := func(name string, n int64) ([]byte, error) {
			return integrity.ReadFileBounded(filepath.Join(dir, name), n)
		}
		meta, e := read("metadata.json", 64<<10)
		if e != nil {
			return e
		}
		sig, e := read("metadata.sig", 4096)
		if e != nil {
			return e
		}
		signature, e := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(sig)))
		if e != nil {
			return e
		}
		latest, e := store.Latest(ctx, source.Registry.Component)
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		if bytes.Equal(meta, latest.Metadata) && bytes.Equal(signature, latest.Signature) {
			if _, e = database.LoadIOC(ctx, source.Registry, time.Now().UTC()); e != nil {
				return e
			}
			result.Sequence, result.Status = latest.Sequence, "UP_TO_DATE"
			return nil
		}
		data, e := read("package.json", database.MaxIOCPackageBytes)
		if e != nil {
			return e
		}
		if e = check(); e != nil {
			return e
		}
		active, e := Install(ctx, source, meta, data, signature, time.Now().UTC())
		if e != nil {
			return e
		}
		result.Status, result.Sequence = "UPDATED", active.Sequence
		return nil
	}
	err = apply()
	return result, errors.Join(err, record(ctx, source, result))
}
