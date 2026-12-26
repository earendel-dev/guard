package process

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
)

// MobileHashManifest binds all three file digests to one signed source activation.
type MobileHashManifest struct {
	Component string            `json:"component"`
	Sequence  uint64            `json:"sequence"`
	Expires   time.Time         `json:"expires"`
	Catalog   string            `json:"catalog"`
	Files     map[string]string `json:"files"`
}

func MobileManifest(dir string) (MobileHashManifest, error) {
	var m MobileHashManifest
	var proof struct{ Key, Body, Signature []byte }
	raw, err := integrity.ReadFileBounded(filepath.Join(dir, "hashes.json"), 16<<10)
	if err != nil {
		return m, err
	}
	if json.Unmarshal(raw, &proof) != nil || len(proof.Key) != ed25519.PublicKeySize ||
		fmt.Sprintf("%x", sha256.Sum256(proof.Key)) != "f1e05df4f85b378e5318b9e0c6cb912fb51767cd2a64fc5c20aec2a6e8e66ebe" ||
		!ed25519.Verify(proof.Key, proof.Body, proof.Signature) || json.Unmarshal(proof.Body, &m) != nil ||
		m.Component != "guard-mobile-clamav-sha256" || m.Sequence < 2026121401 || len(m.Files) != 3 ||
		len(m.Catalog) != 64 || m.Expires.IsZero() {
		return m, errors.New("invalid signed mobile hash manifest")
	}
	for _, name := range []string{"mobile-amnesty.hsb", "mobile-mvt.hsb", "mobile-echap.hsb"} {
		if len(m.Files[name]) != 64 {
			return m, errors.New("incomplete signed mobile hash set")
		}
	}
	return m, nil
}
