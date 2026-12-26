package investigation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/intelligence"
	"github.com/earendel-dev/guard/core/updates"
)

const maxYaraRules = 1 << 20

type YaraRulesUpdateConfig struct {
	Publisher      string               `json:"publisher"`
	BaselineSHA256 string               `json:"baseline_sha256"`
	Source         updates.RemoteSource `json:"source"`
}

type YaraRulesRefreshResult struct {
	Status   string `json:"status"`
	Sequence uint64 `json:"sequence,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
}

// RefreshYaraRules checks only the independently enrolled publisher and endpoints.
func RefreshYaraRules(ctx context.Context, c Config) (YaraRulesRefreshResult, error) {
	return updateYaraRules(ctx, c, nil, updates.NewFetcher())
}

// InstallYaraRules authenticates an owner-selected offline rules package.
func InstallYaraRules(ctx context.Context, c Config, metadataPath, rulesPath, signaturePath string) (YaraRulesRefreshResult, error) {
	var result YaraRulesRefreshResult
	if c.YaraRulesUpdate == nil {
		return result, errors.New("signed YARA rules source must be enrolled before offline installation")
	}
	metadata, err := integrity.ReadFileBounded(metadataPath, 64<<10)
	if err != nil {
		return result, err
	}
	payload, err := integrity.ReadFileBounded(rulesPath, maxYaraRules)
	if err != nil {
		return result, err
	}
	encoded, err := integrity.ReadFileBounded(signaturePath, 4096)
	if err != nil {
		return result, err
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		return result, errors.New("invalid YARA rules signature encoding")
	}
	return updateYaraRules(ctx, c, &updates.Download{Metadata: metadata, Payload: payload, Signature: signature}, nil)
}

func updateYaraRules(parent context.Context, c Config, manual *updates.Download, fetcher intelligence.Downloader) (YaraRulesRefreshResult, error) {
	var result YaraRulesRefreshResult
	if c.YaraRulesUpdate == nil {
		return YaraRulesRefreshResult{Status: "NOT_ENROLLED"}, nil
	}
	yara, err := yaraMaintenanceEngine(c, "yara")
	if err != nil {
		return result, err
	}
	yarax, err := yaraMaintenanceEngine(c, "yara-x")
	if err != nil {
		return result, err
	}
	indexes := []int{yara, yarax}
	y, x := c.NativeEngines[yara], c.NativeEngines[yarax]
	if y.RulesSequence != x.RulesSequence || y.RulesSHA256 == "" || y.RulesSHA256 != x.RulesSHA256 ||
		len(y.AdditionalRules)+len(x.AdditionalRules) != 0 {
		return result, errors.New("YARA and YARA-X must share the enrolled rule identity")
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	for _, rule := range []string{y.RulesPath, x.RulesPath} {
		sample, err := integrity.SampleFileLimit(ctx, rule, maxYaraRules)
		if !filepath.IsAbs(rule) || err != nil || sample.SHA256 != y.RulesSHA256 {
			return result, errors.New("active YARA-family rules failed verification")
		}
	}
	root, release, err := lockYaraUpdateDirectory(c, "signed-yara-rules")
	if err != nil {
		return result, err
	}
	defer release()
	dataDir := filepath.Join(root, "ledger")
	store, err := openYaraRulesStore(ctx, c, dataDir)
	if err != nil {
		return result, err
	}
	enrollment := *c.YaraRulesUpdate
	source := enrollment.Source
	latest, err := store.Latest(ctx, source.Component)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, err
	}
	if y.RulesSequence == 0 && y.RulesSHA256 != enrollment.BaselineSHA256 || y.RulesSequence > latest.Sequence ||
		y.RulesSequence != 0 && y.RulesSequence == latest.Sequence && y.RulesSHA256 != latest.SHA256 {
		return result, errors.New("owner rule selection does not match the signed update history")
	}
	if manual == nil && y.RulesSequence < latest.Sequence {
		active, payload, err := store.Current(ctx, source.Component, time.Now().UTC())
		if err == nil {
			var metadata updates.Metadata
			if json.Unmarshal(active.Metadata, &metadata) != nil {
				return result, errors.New("invalid accepted YARA rules metadata")
			}
			return activateYaraRules(ctx, c, indexes, store, metadata, payload, nil, root, dataDir)
		}
		if !errors.Is(err, updates.ErrExpired) {
			return result, err
		}
	}
	key, _, err := store.SigningIdentity(ctx, source.Component)
	if err != nil {
		return result, err
	}
	source.PublicKey = key
	var download updates.Download
	if manual != nil {
		download = *manual
	} else {
		if source.MetadataURL == "" && source.SignatureURL == "" && source.PayloadURL == "" {
			dir := filepath.Join(filepath.Dir(c.ConfigPath), "incoming", "yara")
			if _, e := os.Lstat(dir); os.IsNotExist(e) {
				return YaraRulesRefreshResult{Status: "NO_APPROVED_REMOTE"}, nil
			}
			if resolved, e := filepath.EvalSymlinks(dir); e != nil || resolved != dir {
				return result, errors.New("invalid YARA update inbox")
			}
			read := func(name string, limit int64) ([]byte, error) {
				return integrity.ReadFileBounded(filepath.Join(dir, name), limit)
			}
			raw, e := read("metadata.json", 64<<10)
			if e != nil {
				return result, e
			}
			sig, e := read("metadata.sig", 4096)
			if e != nil {
				return result, e
			}
			signature, e := base64.StdEncoding.Strict().DecodeString(string(bytes.TrimSpace(sig)))
			if e != nil {
				return result, e
			}
			payload, e := read("rules.yar", maxYaraRules)
			if e != nil {
				return result, e
			}
			if _, e = updates.Verify(raw, payload, signature, key, source.Component, 0, time.Now().UTC()); e != nil {
				return result, e
			}
			if y.RulesSequence == latest.Sequence && bytes.Equal(raw, latest.Metadata) && bytes.Equal(signature, latest.Signature) {
				if e = verifySelectedYaraRules(ctx, c); e != nil {
					return result, e
				}
				return YaraRulesRefreshResult{"UP_TO_DATE", latest.Sequence, latest.SHA256}, nil
			}
			download = updates.Download{Metadata: raw, Payload: payload, Signature: signature}
		} else {
			head, err := fetcher.FetchMetadata(ctx, source, 0, time.Now().UTC())
			if err != nil {
				return result, err
			}
			head.Metadata, head.Signature = bytes.Clone(head.Metadata), bytes.Clone(head.Signature)
			verified, err := updates.VerifyMetadata(head.Metadata, head.Signature, key, source.Component, 0, time.Now().UTC())
			if err != nil {
				return result, err
			}
			if !slices.Contains(source.AllowedLicenses, verified.License) {
				return result, errors.New("signed YARA rules license is not approved")
			}
			if y.RulesSequence == latest.Sequence && bytes.Equal(head.Metadata, latest.Metadata) && bytes.Equal(head.Signature, latest.Signature) {
				if err := verifySelectedYaraRules(ctx, c); err != nil {
					return result, err
				}
				return YaraRulesRefreshResult{"UP_TO_DATE", latest.Sequence, latest.SHA256}, nil
			}
			if verified.Sequence <= latest.Sequence {
				return result, updates.ErrRollback
			}
			download, err = fetcher.FetchPayload(ctx, source, head, latest.Sequence, time.Now().UTC())
		}
		if err != nil {
			return result, err
		}
	}
	metadata, err := updates.Verify(download.Metadata, download.Payload, download.Signature, source.PublicKey, source.Component, latest.Sequence, time.Now().UTC())
	if err != nil {
		return result, err
	}
	return activateYaraRules(ctx, c, indexes, store, metadata, download.Payload, &download, root, dataDir)
}

func verifySelectedYaraRules(ctx context.Context, c Config) error {
	var selected []int
	for index, engine := range c.NativeEngines {
		if (engine.Kind == "yara" || engine.Kind == "yara-x") && engine.RulesSequence != 0 {
			selected = append(selected, index)
		}
	}
	if len(selected) == 0 && c.YaraRulesUpdate == nil {
		return nil
	}
	if c.YaraRulesUpdate == nil || !filepath.IsAbs(c.ConfigPath) {
		return errors.New("signed YARA rules enrollment is missing")
	}
	root := filepath.Join(filepath.Dir(c.ConfigPath), "signed-yara-rules-updates", "ledger")
	info, err := os.Lstat(filepath.Join(root, "state.json"))
	if len(selected) == 0 && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("signed YARA rules ledger is missing or unsafe")
	}
	store, err := openYaraRulesStore(ctx, c, root)
	if err != nil {
		return err
	}
	active, _, err := store.Current(ctx, c.YaraRulesUpdate.Source.Component, time.Now().UTC())
	if len(selected) == 0 && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var metadata updates.Metadata
	if err != nil || json.Unmarshal(active.Metadata, &metadata) != nil || len(selected) != 2 {
		return errors.New("signed YARA rules have expired, failed verification or await activation")
	}
	path := filepath.Join(root, "blob-"+metadata.SHA256+".bin")
	for _, index := range selected {
		engine := c.NativeEngines[index]
		if engine.RulesSequence != metadata.Sequence || engine.RulesPath != path || engine.RulesSHA256 != metadata.SHA256 ||
			!engine.Expires.Equal(metadata.Expires) || engine.Publisher != c.YaraRulesUpdate.Publisher || engine.License != metadata.License ||
			!slices.Contains(c.YaraRulesUpdate.Source.AllowedLicenses, metadata.License) {
			return errors.New("YARA rule enrollment differs from the current signed data")
		}
	}
	return nil
}

func openYaraRulesStore(ctx context.Context, c Config, dataDir string) (*updates.Store, error) {
	enrollment := c.YaraRulesUpdate
	if enrollment == nil || strings.TrimSpace(enrollment.Publisher) == "" || len(enrollment.Publisher) > 256 ||
		len(enrollment.Source.AllowedLicenses) == 0 || len(enrollment.Source.AllowedLicenses) > 32 || !disjointSourceStorage(dataDir, c) {
		return nil, errors.New("invalid signed YARA rules enrollment")
	}
	decoded, err := hex.DecodeString(enrollment.BaselineSHA256)
	if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != enrollment.BaselineSHA256 {
		return nil, errors.New("signed YARA rules enrollment requires the approved baseline digest")
	}
	if path, err := resolveDestination(dataDir); err != nil || path != dataDir {
		return nil, errors.New("invalid private YARA rules ledger path")
	}
	source := enrollment.Source
	if source.MetadataURL != "" || source.SignatureURL != "" || source.PayloadURL != "" {
		if err := updates.ValidateRemote(source); err != nil {
			return nil, err
		}
	}
	return updates.OpenStore(ctx, dataDir, map[string]ed25519.PublicKey{source.Component: source.PublicKey})
}

func activateYaraRules(ctx context.Context, c Config, indexes []int, store *updates.Store, metadata updates.Metadata,
	payload []byte, download *updates.Download, root, dataDir string) (YaraRulesRefreshResult, error) {
	var result YaraRulesRefreshResult
	enrollment := c.YaraRulesUpdate
	if len(payload) == 0 || len(payload) > maxYaraRules || !utf8.Valid(payload) || bytes.ContainsRune(payload, 0) ||
		!slices.Contains(enrollment.Source.AllowedLicenses, metadata.License) {
		return result, errors.New("signed YARA rules exceed the text profile or license approval")
	}
	file, err := os.CreateTemp(root, ".pending-rules-*.yar")
	if err != nil {
		return result, err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(payload)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return result, err
	}
	for _, index := range indexes {
		engine := c.NativeEngines[index]
		engine.RulesPath, engine.RulesSHA256, engine.RulesFormat = file.Name(), metadata.SHA256, "yar"
		engine.Publisher, engine.License, engine.Expires = enrollment.Publisher, metadata.License, metadata.Expires
		if err := verifyYaraRuleLoading(ctx, c, engine); err != nil {
			return result, err
		}
	}
	if err := acceptYaraRules(ctx, c, store, metadata, download); err != nil {
		return result, err
	}
	blob := filepath.Join(dataDir, "blob-"+metadata.SHA256+".bin")
	err = updateNativeEnrollments(ctx, c, indexes, func(fields map[string]json.RawMessage) error {
		for name, value := range map[string]any{
			"rules_path": blob, "rules_sha256": metadata.SHA256, "rules_format": "yar", "rules_sequence": metadata.Sequence,
			"publisher": enrollment.Publisher, "license": metadata.License, "expires": metadata.Expires,
		} {
			encoded, err := json.Marshal(value)
			if err != nil {
				return fmt.Errorf("cannot encode YARA rule enrollment field %s: %w", name, err)
			}
			fields[name] = encoded
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	return YaraRulesRefreshResult{"UPDATED", metadata.Sequence, metadata.SHA256}, nil
}

func acceptYaraRules(ctx context.Context, c Config, store *updates.Store, metadata updates.Metadata, download *updates.Download) error {
	release, err := configuration.Hold(ctx, c.ConfigPath, c.ConfigSHA256)
	if err != nil {
		return err
	}
	defer release()
	if configurationIntegrityBlocked(c) || !metadata.Expires.After(time.Now().UTC()) {
		return errors.New("YARA rule activation blocked by integrity stop or expired metadata")
	}
	if download != nil {
		if _, err := store.Install(ctx, metadata.Component, download.Metadata, download.Payload, download.Signature, time.Now().UTC()); err != nil {
			return err
		}
	}
	latest, _, err := store.Current(ctx, metadata.Component, time.Now().UTC())
	if err != nil || latest.Sequence != metadata.Sequence || latest.SHA256 != metadata.SHA256 || configurationIntegrityBlocked(c) {
		return errors.New("accepted YARA rules changed or are no longer eligible for selection")
	}
	return nil
}
