package investigation

import (
	"context"
	"errors"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/guard"
	"github.com/earendel-dev/guard/core/model"
)

// ReplayCase shares session ownership/cancellation with acquisition and export.
func (s *Service) ReplayCase(parent context.Context, source, key string) (string, error) {
	return s.offlineSession(parent, "OFFLINE_REANALYSIS", func(ctx context.Context) (*model.Report, string, error) {
		return runGuardedOffline(ctx, s.config, "OFFLINE_REANALYSIS", func(checked context.Context) (*model.Report, string, error) {
			return s.reanalyzeSaved(checked, s.config, source, key)
		}, source)
	})
}

// ImportAndroidQF shares session ownership and cancellation with acquisition and export.
func (s *Service) ImportAndroidQF(parent context.Context, directory string, consent bool) (string, error) {
	if !consent {
		return "", errors.New("saved-data owner authorization required")
	}
	return s.offlineSession(parent, "IMPORTING_ANDROIDQF", func(ctx context.Context) (*model.Report, string, error) {
		return ImportAndroidQF(acquisition.WithAndroidQFProgress(ctx, s.androidQFProgress), s.config, directory, consent)
	})
}

func (s *Service) androidQFProgress(phase string, done, total int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running && !s.tamperBlocked {
		s.progress = phase
		s.savedBytesDone, s.savedBytesTotal = done, total
	}
}

func (s *Service) ImportIOSBackup(parent context.Context, directory string, consent bool) (string, error) {
	return s.importIOSBackup(parent, directory, consent, false)
}

func (s *Service) ImportIOSBackupWithPassword(parent context.Context, directory string, consent bool, password []byte) (string, error) {
	if !consent {
		return "", errors.New("saved-data owner authorization required")
	}
	return s.offlineSession(parent, "IMPORTING_IOS_BACKUP", func(ctx context.Context) (*model.Report, string, error) {
		return ImportIOSBackupWithPassword(ctx, s.config, directory, consent, password)
	})
}

func (s *Service) ImportIOSFilesystem(parent context.Context, source string, consent bool) (string, error) {
	if !consent {
		return "", errors.New("saved-filesystem owner authorization required")
	}
	return s.offlineSession(parent, "IMPORTING_IOS_FILESYSTEM", func(ctx context.Context) (*model.Report, string, error) {
		return ImportIOSFilesystem(ctx, s.config, source, consent)
	})
}

func (s *Service) ImportSamsungBackup(parent context.Context, source string, consent bool) (string, error) {
	if !consent {
		return "", errors.New("saved-data owner authorization required")
	}
	return s.offlineSession(parent, "IMPORTING_SAMSUNG_BACKUP", func(ctx context.Context) (*model.Report, string, error) {
		return ImportSamsungBackup(ctx, s.config, source, consent)
	})
}

func (s *Service) ImportIOSDecryptedBackup(parent context.Context, directory string, consent bool) (string, error) {
	return s.importIOSBackup(parent, directory, consent, true)
}

func (s *Service) importIOSBackup(parent context.Context, directory string, consent, decryptionReceipt bool) (string, error) {
	if !consent {
		return "", errors.New("saved-data owner authorization required")
	}
	return s.offlineSession(parent, "IMPORTING_IOS_BACKUP", func(ctx context.Context) (*model.Report, string, error) {
		if decryptionReceipt {
			return ImportIOSDecryptedBackup(ctx, s.config, directory, consent)
		}
		return ImportIOSBackup(ctx, s.config, directory, consent)
	})
}

func (s *Service) ImportBugreport(parent context.Context, source string, consent bool) (string, error) {
	if !consent {
		return "", errors.New("saved-bugreport owner authorization required")
	}
	return s.offlineSession(parent, "IMPORTING_BUGREPORT", func(ctx context.Context) (*model.Report, string, error) {
		return ImportBugreport(ctx, s.config, source, consent)
	})
}

func (s *Service) ImportIntrusionLogs(parent context.Context, source string, consent bool) (string, error) {
	if !consent {
		return "", errors.New("saved-data owner authorization required")
	}
	return s.offlineSession(parent, "IMPORTING_INTRUSION_LOGS", func(ctx context.Context) (*model.Report, string, error) {
		return ImportIntrusionLogs(ctx, s.config, source, consent)
	})
}

func (s *Service) offlineSession(parent context.Context, progress string, run func(context.Context) (*model.Report, string, error)) (string, error) {
	return s.offlineSessionFor(parent, progress, nil, run)
}

func (s *Service) offlineSessionFor(parent context.Context, progress string, expected *model.Report, run func(context.Context) (*model.Report, string, error)) (string, error) {
	s.mu.Lock()
	if s.integrityBlockedLocked() {
		s.mu.Unlock()
		return "", guard.ErrUntrusted
	}
	if s.running || s.updating {
		s.mu.Unlock()
		return "", errors.New("an investigation is already running")
	}
	if expected != nil && s.latest != expected {
		s.mu.Unlock()
		return "", errors.New("selected report changed")
	}
	previousRoot, previousPin, previousKey := s.casePath, s.savedSignature, s.savedKeyPath
	ctx, cancel := s.analysisContextLocked(parent)
	ctx = context.WithValue(ctx, integrityFailureKey{}, func() string {
		s.latchIntegrityFailure()
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.integrityPersistence
	})
	s.running = true
	s.cancel = cancel
	s.latest = nil
	s.savedSignature = ""
	s.savedKeyPath = ""
	s.progress = progress
	s.nativeOutcomes = nil
	s.nativeFileCompleted, s.nativeFileTotal, s.nativeActive, s.nativeAvailableMiB = 0, 0, 0, 0
	s.mu.Unlock()
	defer func() { cancel(); s.mu.Lock(); s.running = false; s.cancel = nil; s.mu.Unlock() }()
	report, path, err := run(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.casePath = path
	s.latest = report
	if expected != nil && report == nil && path == "" && !s.tamperBlocked {
		s.latest, s.casePath, s.savedSignature, s.savedKeyPath = expected, previousRoot, previousPin, previousKey
	}
	if s.tamperBlocked {
		s.progress = "RUNTIME_REVIEW_REQUIRED"
		return path, errors.Join(err, guard.ErrUntrusted)
	}
	if err != nil {
		s.progress = "REANALYSIS_FAILED"
		return path, err
	}
	s.progress = "FINISHED"
	return path, nil
}
