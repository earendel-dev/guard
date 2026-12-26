package investigation

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/vault"
)

type auditSnapshot struct {
	root             string
	caseID           string
	signature        string
	events           []audit.Event
	verifiedAt       time.Time
	expires          time.Time
	pending          bool
	tail             string
	ciphertextSHA256 string
}

type AuditPage struct {
	CaseID           string     `json:"case_id"`
	VerifiedAt       time.Time  `json:"verified_at"`
	Expires          time.Time  `json:"expires"`
	Stream           string     `json:"stream"`
	Kinds            []string   `json:"kinds"`
	Statuses         []string   `json:"statuses"`
	Page             audit.Page `json:"page"`
	Pending          bool       `json:"pending"`
	TailStatus       string     `json:"tail_status,omitempty"`
	CiphertextSHA256 string     `json:"ciphertext_sha256,omitempty"`
}

// LoadLogs verifies the complete case and the owner's separate key before decrypting its audit stream.
func (s *Service) LoadLogs(parent context.Context, root, key string) (AuditPage, error) {
	return s.LoadSelectedLogs(parent, root, key, s.BeginLogSelection())
}

// BeginLogSelection invalidates the previous view before native dialogs are opened.
func (s *Service) BeginLogSelection() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = nil
	s.logEpoch++
	return s.logEpoch
}

func (s *Service) LoadSelectedLogs(parent context.Context, root, key string, epoch uint64) (AuditPage, error) {
	ctx, done, err := s.sourceTask(parent, "VERIFYING_CASE_LOG", false)
	if err != nil {
		return AuditPage{}, err
	}
	defer done()
	s.mu.Lock()
	if s.logEpoch != epoch {
		s.mu.Unlock()
		return AuditPage{}, errors.New("log selection was cancelled")
	}
	s.mu.Unlock()
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil {
		return AuditPage{}, err
	}
	canonical, err = filepath.Abs(canonical)
	if err != nil {
		return AuditPage{}, err
	}
	opened, err := vault.OpenContext(ctx, canonical, key)
	if err != nil {
		return AuditPage{}, err
	}
	raw, err := opened.ReadVerified("audit.jsonl")
	if err != nil {
		return AuditPage{}, err
	}
	events, err := audit.Parse(raw)
	if err != nil {
		return AuditPage{}, err
	}
	if err = ctx.Err(); err != nil {
		return AuditPage{}, err
	}
	now := time.Now().UTC()
	snapshot := &auditSnapshot{root: canonical, caseID: opened.ID, signature: opened.ManifestSignature(), events: events, verifiedAt: now, expires: now.Add(10 * time.Minute)}

	return s.installLogSnapshot(ctx, snapshot, epoch)
}

// LoadSelectedPendingLogs authenticates only available journal events, never a complete case.
func (s *Service) LoadSelectedPendingLogs(parent context.Context, root, key string, epoch uint64) (AuditPage, error) {
	ctx, done, err := s.sourceTask(parent, "VERIFYING_CASE_LOG", false)
	if err != nil {
		return AuditPage{}, err
	}
	defer done()
	s.mu.Lock()
	current := s.logEpoch == epoch
	s.mu.Unlock()
	if !current {
		return AuditPage{}, errors.New("log selection was cancelled")
	}
	inspection, err := vault.InspectPendingAudit(root, key)
	if err != nil {
		return AuditPage{}, err
	}
	now := time.Now().UTC()
	snapshot := &auditSnapshot{caseID: inspection.CaseID, events: inspection.Events, verifiedAt: now, expires: now.Add(10 * time.Minute), pending: true, tail: inspection.TailStatus, ciphertextSHA256: inspection.CiphertextSHA256}
	return s.installLogSnapshot(ctx, snapshot, epoch)
}

func (s *Service) installLogSnapshot(ctx context.Context, snapshot *auditSnapshot, epoch uint64) (AuditPage, error) {
	if err := ctx.Err(); err != nil {
		return AuditPage{}, err
	}
	s.mu.Lock()
	if s.logEpoch != epoch {
		s.mu.Unlock()
		return AuditPage{}, errors.New("log view was closed during verification")
	}
	s.logs = snapshot
	s.mu.Unlock()
	time.AfterFunc(10*time.Minute, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.logEpoch == epoch {
			s.logs = nil
			s.logEpoch++
		}
	})
	return snapshot.query(audit.Filter{})
}

func (snapshot *auditSnapshot) query(filter audit.Filter) (AuditPage, error) {
	page, err := audit.Query(snapshot.events, filter)
	if err != nil {
		return AuditPage{}, err
	}
	result := AuditPage{CaseID: snapshot.caseID, VerifiedAt: snapshot.verifiedAt, Expires: snapshot.expires, Stream: "audit.jsonl", Page: page, Kinds: []string{}, Statuses: []string{}}
	result.Pending, result.TailStatus, result.CiphertextSHA256 = snapshot.pending, snapshot.tail, snapshot.ciphertextSHA256
	if snapshot.pending {
		result.Stream = "audit.pending"
	}
	kinds, statuses := map[string]bool{}, map[string]bool{}
	for _, event := range snapshot.events {
		if !kinds[event.Kind] {
			kinds[event.Kind] = true
			result.Kinds = append(result.Kinds, event.Kind)
		}
		if !statuses[event.Status] {
			statuses[event.Status] = true
			result.Statuses = append(result.Statuses, event.Status)
		}
	}
	return result, nil
}

func (s *Service) QueryLogs(filter audit.Filter) (AuditPage, error) {
	s.mu.Lock()
	snapshot := s.logs
	if snapshot == nil || !time.Now().Before(snapshot.expires) {
		s.logs = nil
		s.mu.Unlock()
		return AuditPage{}, errors.New("log view expired or no verified case selected")
	}
	s.mu.Unlock()
	return snapshot.query(filter)
}

// ClearLogs releases this memory view; it does not guarantee erasure of browser/OS copies.
func (s *Service) ClearLogs() { s.BeginLogSelection() }

// ExportLogCase exports the complete originally selected encrypted case, never filtered rows.
func (s *Service) ExportLogCase(parent context.Context, destination string) error {
	_, err := s.ExportLogCaseUsing(parent, func(string) (string, error) { return destination, nil })
	return err
}
