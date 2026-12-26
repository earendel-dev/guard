package investigation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/intelligence"
	"github.com/earendel-dev/guard/core/updates"
	workers "github.com/earendel-dev/guard/modules"
)

// SourceReview is short lived and cannot be used to substitute descriptor bytes at confirmation.
type SourceReview struct {
	Proposal intelligence.Proposal `json:"proposal"`
	Nonce    string                `json:"nonce"`
	Expires  time.Time             `json:"expires"`
}

// SourceHealth returns public source provenance only, never local case paths, keys or evidence.
func (s *Service) SourceHealth(ctx context.Context) []intelligence.Health {
	s.mu.Lock()
	sources := append([]intelligence.ManagedSource(nil), s.config.Sources...)
	active := ""
	if s.config.IOC != nil {
		active = s.config.IOC.Database.Component
	}
	s.mu.Unlock()
	result := make([]intelligence.Health, 0, len(sources))
	for _, source := range sources {
		h := intelligence.Probe(ctx, source, time.Now().UTC())
		h.Active = source.Registry.Component == active
		result = append(result, h)
	}
	return result
}

// ReviewSource reads only a native owner-selected public descriptor. It does not trust or enroll it.
func (s *Service) ReviewSource(ctx context.Context, path string) (*SourceReview, error) {
	ctx, done, err := s.sourceTask(ctx, "SOURCE_REVIEW", false)
	if err != nil {
		return nil, err
	}
	defer done()
	data, err := integrity.ReadFileBounded(path, 64<<10)
	if err != nil {
		return nil, err
	}
	p, err := intelligence.Review(data)
	if err != nil {
		return nil, err
	}
	token := make([]byte, 32)
	if _, err = rand.Read(token); err != nil {
		return nil, err
	}
	review := &SourceReview{Proposal: p, Nonce: hex.EncodeToString(token), Expires: time.Now().UTC().Add(5 * time.Minute)}
	s.mu.Lock()
	s.proposal = review
	s.mu.Unlock()
	copy := *review
	encoded, _ := json.Marshal(review.Proposal)
	if err = json.Unmarshal(encoded, &copy.Proposal); err != nil {
		return nil, err
	}
	return &copy, nil
}

func (s *Service) sourceTask(parent context.Context, progress string, hold bool) (context.Context, func(), error) {
	if err := parent.Err(); err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	if s.running || s.updating {
		s.mu.Unlock()
		return nil, nil, errors.New("another operation is active")
	}
	ctx, cancel := context.WithCancel(parent)
	s.updating = true
	s.cancel = cancel
	previous := s.progress
	s.progress = progress
	c := s.config
	s.mu.Unlock()
	release := func() {}
	done := func() {
		release()
		cancel()
		s.mu.Lock()
		s.updating = false
		s.cancel = nil
		if s.tamperBlocked {
			s.progress = "RUNTIME_REVIEW_REQUIRED"
		} else {
			s.progress = previous
		}
		s.mu.Unlock()
	}
	if hold {
		var err error
		release, err = configuration.Hold(ctx, c.ConfigPath, c.ConfigSHA256)
		if err != nil {
			release = func() {}
			done()
			return nil, nil, err
		}
	}
	return ctx, done, nil
}

func (s *Service) taskConfig() Config { s.mu.Lock(); defer s.mu.Unlock(); return s.config }

func persistSources(ctx context.Context, c Config) (Config, error) {
	return persistOwnerFields(ctx, c, map[string]any{"sources": c.Sources, "ioc": c.IOC, "data_root": c.DataRoot})
}

func persistOwnerFields(ctx context.Context, c Config, fields map[string]any) (Config, error) {
	if c.ConfigPath == "" || c.ConfigSHA256 == "" {
		return c, errors.New("persisted owner configuration required")
	}
	data, err := integrity.ReadFileBounded(c.ConfigPath, 1<<20)
	if err != nil {
		return c, err
	}
	// Preserve unrelated and future owner settings instead of serializing only today's Go struct.
	var raw map[string]json.RawMessage
	if err = json.Unmarshal(data, &raw); err != nil || raw == nil {
		return c, errors.New("owner configuration invalid")
	}
	for key, value := range fields {
		b, e := json.Marshal(value)
		if e != nil {
			return c, e
		}
		raw[key] = b
	}
	data, err = json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return c, err
	}
	hash, err := configuration.Save(ctx, c.ConfigPath, data, c.ConfigSHA256)
	if err != nil {
		return c, err
	}
	c.ConfigSHA256 = hash
	return c, nil
}

func approvedIOCWorker(c Config) (string, string, error) {
	path := filepath.Join(filepath.Dir(filepath.Dir(c.PostureScript)), "ioc", "analyze.py")
	if c.IOC != nil {
		path = c.IOC.Script
	}
	expected, err := workers.Digest("ioc")
	if err != nil {
		return "", "", err
	}
	actual, err := integrity.Digest(path)
	if err != nil || actual != expected {
		return "", "", errors.New("bundled IOC worker integrity failed; explicit component repair required")
	}
	return path, expected, nil
}

func disjointSourceStorage(root string, c Config) bool {
	for _, private := range []string{c.EvidenceRoot, c.KeyRoot} {
		if !filepath.IsAbs(private) {
			return false
		}
		a, e1 := resolveDestination(root)
		b, e2 := resolveDestination(private)
		if e1 != nil || e2 != nil {
			return false
		}
		a = strings.ToLower(filepath.Clean(a))
		b = strings.ToLower(filepath.Clean(b))
		if a == b || strings.HasPrefix(a, b+string(filepath.Separator)) || strings.HasPrefix(b, a+string(filepath.Separator)) {
			return false
		}
	}
	return true
}

func (s *Service) ConfirmSource(ctx context.Context, nonce, fingerprint string) error {
	ctx, done, err := s.sourceTask(ctx, "SOURCE_ENROLLMENT", false)
	if err != nil {
		return err
	}
	defer done()
	s.mu.Lock()
	review := s.proposal
	s.proposal = nil
	s.mu.Unlock()
	if review == nil || nonce != review.Nonce || !time.Now().Before(review.Expires) || fingerprint != review.Proposal.Fingerprint {
		return errors.New("source review expired or independent fingerprint confirmation mismatched")
	}
	c := s.taskConfig()
	path, hash, err := approvedIOCWorker(c)
	if err != nil {
		return err
	}
	id := review.Proposal.Descriptor.Component
	key := review.Proposal.Descriptor.PublicKey
	root := ""
	replace := -1
	for i, old := range c.Sources {
		if old.Registry.Component == id {
			if old.Registry.PublicKey != key {
				return errors.New("publisher key change requires a verified rotation procedure")
			}
			root = old.Registry.StoreRoot
			replace = i
		}
	}
	if c.IOC != nil && c.IOC.Database.Component == id {
		if c.IOC.Database.PublicKey != key {
			return errors.New("publisher key change requires a verified rotation procedure")
		}
		root = c.IOC.Database.StoreRoot
	}
	if replace < 0 && len(c.Sources) >= 32 {
		return errors.New("source registry limit reached")
	}
	if c.DataRoot == "" {
		c.DataRoot = filepath.Join(filepath.Dir(c.EvidenceRoot), "intelligence")
	}
	if !filepath.IsAbs(c.DataRoot) || !disjointSourceStorage(c.DataRoot, c) {
		return errors.New("source storage must be outside cases and owner keys")
	}
	if err = os.MkdirAll(c.DataRoot, 0700); err != nil {
		return err
	}
	c.DataRoot, err = filepath.EvalSymlinks(c.DataRoot)
	if err != nil || !disjointSourceStorage(c.DataRoot, c) {
		return errors.New("unsafe source storage")
	}
	if err = integrity.RestrictDirectory(c.DataRoot); err != nil {
		return err
	}
	if root == "" {
		root = filepath.Join(c.DataRoot, "source-"+id)
	}
	if !disjointSourceStorage(root, c) {
		return errors.New("unsafe source storage")
	}
	enrolled, err := intelligence.Enroll(ctx, review.Proposal, fingerprint, root)
	if err != nil {
		return err
	}
	c.Sources = append([]intelligence.ManagedSource(nil), c.Sources...)
	if replace < 0 {
		c.Sources = append(c.Sources, enrolled)
	} else {
		c.Sources[replace] = enrolled
	}
	if c.IOC == nil || c.IOC.Database.Component == id {
		c.IOC = &IOCConfig{Database: enrolled.Registry, Script: path, SHA256: hash}
	}
	c, err = persistSources(ctx, c)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.config = c
	s.mu.Unlock()
	return nil
}

func (s *Service) SelectSource(ctx context.Context, id string) error {
	ctx, done, err := s.sourceTask(ctx, "SOURCE_SELECTION", false)
	if err != nil {
		return err
	}
	defer done()
	c := s.taskConfig()
	source, err := findSource(c, id)
	if err != nil {
		return err
	}
	path, hash, err := approvedIOCWorker(c)
	if err != nil {
		return err
	}
	c.IOC = &IOCConfig{Database: source.Registry, Script: path, SHA256: hash}
	c, err = persistSources(ctx, c)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.config = c
	s.mu.Unlock()
	return nil
}

func findSource(c Config, id string) (intelligence.ManagedSource, error) {
	for _, source := range c.Sources {
		if source.Registry.Component == id {
			return source, nil
		}
	}
	return intelligence.ManagedSource{}, errors.New("approved source not found")
}

func (s *Service) UpdateSource(parent context.Context, id string) (intelligence.UpdateStatus, error) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	ctx, done, err := s.sourceTask(ctx, "SOURCE_UPDATE", true)
	if err != nil {
		return intelligence.UpdateStatus{}, err
	}
	defer done()
	source, err := findSource(s.taskConfig(), id)
	if err != nil {
		return intelligence.UpdateStatus{}, err
	}
	return intelligence.Refresh(ctx, source, updates.NewFetcher(), time.Now().UTC())
}

type ActiveIOCRefreshResult struct {
	Status    string `json:"status"`
	Component string `json:"component,omitempty"`
	Sequence  uint64 `json:"sequence,omitempty"`
}

// RefreshActiveIOC is the maintenance entry point for the selected signed
// source. Endpoint and signing policy must come from its reviewed enrollment.
func (s *Service) RefreshActiveIOC(parent context.Context) (ActiveIOCRefreshResult, error) {
	return s.refreshActiveIOC(parent, updates.NewFetcher())
}

func (s *Service) refreshActiveIOC(parent context.Context, fetcher intelligence.Downloader) (ActiveIOCRefreshResult, error) {
	var result ActiveIOCRefreshResult
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	ctx, done, err := s.sourceTask(ctx, "SOURCE_UPDATE", true)
	if err != nil {
		return result, err
	}
	defer done()
	c := s.taskConfig()
	if !filepath.IsAbs(c.ConfigPath) || c.ConfigSHA256 == "" {
		return result, errors.New("IOC maintenance requires a persisted owner profile")
	}
	checkIntegrity := func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.integrityBlockedLocked() {
			return errors.New("owner profile has an integrity stop")
		}
		return nil
	}
	if err := checkIntegrity(); err != nil {
		return result, err
	}
	if c.IOC == nil {
		return ActiveIOCRefreshResult{Status: "NOT_ENROLLED"}, nil
	}
	selected := c.IOC.Database
	result.Component = selected.Component
	var approved *intelligence.ManagedSource
	for i := range c.Sources {
		entry := &c.Sources[i]
		if entry.Registry.Component != selected.Component {
			continue
		}
		if approved != nil || !reflect.DeepEqual(selected, entry.Registry) {
			return result, errors.New("active IOC selection does not match its reviewed enrollment")
		}
		approved = entry
	}
	if approved == nil {
		result.Status = "NO_APPROVED_REMOTE"
		return result, nil
	}
	if !disjointSourceStorage(approved.Registry.StoreRoot, c) {
		return result, errors.New("IOC maintenance storage overlaps case or key storage")
	}
	if approved.Remote == nil {
		dir := filepath.Join(filepath.Dir(c.ConfigPath), "incoming", "ioc")
		var status intelligence.UpdateStatus
		var e error
		if _, err := os.Lstat(dir); filepath.IsAbs(c.ConfigPath) && !os.IsNotExist(err) {
			status, e = intelligence.RefreshDirectory(ctx, *approved, checkIntegrity, dir)
		} else {
			status, e = intelligence.RefreshInbox(ctx, *approved, checkIntegrity)
		}
		result.Status, result.Sequence = status.Status, status.Sequence
		return result, e
	}
	status, err := intelligence.RefreshWithActivationCheck(ctx, *approved, fetcher, time.Now().UTC(), checkIntegrity)
	result.Status, result.Sequence = status.Status, status.Sequence
	return result, err
}

func (s *Service) InstallSource(ctx context.Context, id, metadata, payload, signature string) (intelligence.UpdateStatus, error) {
	ctx, done, err := s.sourceTask(ctx, "SOURCE_OFFLINE_INSTALL", true)
	if err != nil {
		return intelligence.UpdateStatus{}, err
	}
	defer done()
	source, err := findSource(s.taskConfig(), id)
	if err != nil {
		return intelligence.UpdateStatus{}, err
	}
	return intelligence.InstallFiles(ctx, source, metadata, payload, signature)
}
