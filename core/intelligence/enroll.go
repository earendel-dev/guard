package intelligence

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/earendel-dev/guard/core/database"
	"path/filepath"
	"time"
)

// Enroll requires explicit fingerprint confirmation. The caller supplies the private application path.
func Enroll(ctx context.Context, proposal Proposal, confirmedFingerprint, storeRoot string) (ManagedSource, error) {
	var source ManagedSource
	if confirmedFingerprint == "" || confirmedFingerprint != proposal.Fingerprint || !filepath.IsAbs(storeRoot) {
		return source, errors.New("independently confirmed fingerprint and private storage required")
	}
	encoded, err := json.Marshal(proposal.Descriptor)
	if err != nil {
		return source, err
	}
	checked, err := Review(encoded)
	if err != nil || checked.Fingerprint != proposal.Fingerprint {
		return source, errors.New("source proposal integrity invalid")
	}
	d := proposal.Descriptor
	source = ManagedSource{Registry: database.RegistryEntry{Component: d.Component, Publisher: d.Publisher, PublicKey: d.PublicKey, StoreRoot: storeRoot, AgingHours: d.AgingHours, StaleHours: d.StaleHours, ExpiryHours: d.ExpiryHours, Licenses: append([]string(nil), d.Licenses...)}, Licenses: append([]string(nil), d.Licenses...), Remote: d.Remote, ReviewedAt: time.Now().UTC(), Fingerprint: proposal.Fingerprint, DescriptorSHA256: proposal.DescriptorSHA256}
	if _, err = Open(ctx, source); err != nil {
		return ManagedSource{}, err
	}
	return source, nil
}
