package investigation

import (
	"context"
	"errors"
	"github.com/earendel-dev/guard/core/vault"
	"os"
	"strings"
)

func (s *Service) RecoverCase(parent context.Context, source, key, destination string, consent bool) (vault.RecoveryReceipt, error) {
	if !consent {
		return vault.RecoveryReceipt{}, errors.New("specific local plaintext recovery consent required")
	}
	ctx, done, err := s.sourceTask(parent, "RECOVERING_COMPLETE_CASE", false)
	if err != nil {
		return vault.RecoveryReceipt{}, err
	}
	defer done()
	dest, err := s.recoveryTarget(destination)
	if err != nil {
		return vault.RecoveryReceipt{}, err
	}
	return vault.RecoverContext(ctx, source, key, dest)
}

func (s *Service) RecoverPendingCase(parent context.Context, source, key, destination string, consent bool) (vault.PendingRecoveryReceipt, error) {
	if !consent {
		return vault.PendingRecoveryReceipt{}, errors.New("specific local plaintext recovery consent required")
	}
	ctx, done, err := s.sourceTask(parent, "RECOVERING_PENDING_CASE", false)
	if err != nil {
		return vault.PendingRecoveryReceipt{}, err
	}
	defer done()
	dest, err := s.recoveryTarget(destination)
	if err != nil {
		return vault.PendingRecoveryReceipt{}, err
	}
	return vault.RecoverPending(ctx, source, key, dest, consent)
}

func (s *Service) recoveryTarget(destination string) (string, error) {
	c := s.taskConfig()
	dest, err := resolveDestination(destination)
	if err != nil {
		return "", err
	}
	for _, protected := range []string{c.EvidenceRoot, c.KeyRoot} {
		if protected == "" {
			continue
		}
		root, e := resolveDestination(protected)
		if e != nil {
			return "", e
		}
		a, b := strings.ToLower(dest), strings.ToLower(root)
		if a == b || strings.HasPrefix(a, b+string(os.PathSeparator)) {
			return "", errors.New("plaintext recovery cannot enter configured case/key storage")
		}
	}
	return dest, nil
}

func (s *Service) RestoreBackup(parent context.Context, source, key, destination string, consent bool) (vault.BackupRecovery, error) {
	if !consent {
		return vault.BackupRecovery{}, errors.New("specific local plaintext recovery consent required")
	}
	ctx, done, err := s.sourceTask(parent, "RESTORING_BACKUP", false)
	if err != nil {
		return vault.BackupRecovery{}, err
	}
	defer done()
	dest, err := s.recoveryTarget(destination)
	if err != nil {
		return vault.BackupRecovery{}, err
	}
	return vault.RestoreBackup(ctx, source, key, dest, consent)
}
