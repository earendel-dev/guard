package investigation

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

// ClamAVFollowup describes the scope before consent. Never send key or input
// paths to the webview. A limited file is neither a detection nor a clean scan.
type ClamAVFollowup struct {
	Mode    string `json:"mode"`
	Limited int    `json:"limited"`
}

func clamAVFollowup(r *model.Report) ClamAVFollowup {
	var offer ClamAVFollowup
	if r == nil || r.CaseID == "" {
		return offer
	}
	for _, c := range r.Checks {
		if c.ID == "runtime-file-integrity" && c.Status != "COMPLETED" {
			return ClamAVFollowup{}
		}
		switch c.Artifact {
		case "apk.inventory.json":
			if c.ID == "apk-acquisition" {
				offer.Mode = "FILES"
			}
		case scanCheckpoint:
			if c.ID == "native-retry-source" && c.Status == "COMPLETED" {
				offer.Mode = "SUPPLEMENT"
			}
		case "androidqf.import.json", "ios.import.json", "ios-filesystem.import.json", "samsung.import.json", "bugreport.import.json", "intrusion.import.json":
			if r.Acquisition != nil && r.Acquisition.Saved != nil && (c.Status == "COMPLETED" || c.Status == "PARTIAL") {
				offer.Mode = "COPY"
			}
		}
		if c.Tool != "clamav" || c.Scanner == nil || c.Scanner.Limited <= 0 {
			continue
		}
		if c.ClamAVTiming == "EXTENDED" {
			return ClamAVFollowup{}
		}
		if c.Status == "PARTIAL" && (c.ClamAVTiming == "STANDARD" || c.ClamAVTiming == "RETRY") {
			offer.Limited += c.Scanner.Limited
		}
	}
	if offer.Limited == 0 || offer.Mode == "" {
		return ClamAVFollowup{}
	}
	return offer
}

// Called under s.mu for both the status snapshot and the explicit action.
func (s *Service) followupLocked() ClamAVFollowup {
	if !s.running && !s.updating && !s.tamperBlocked && s.casePath != "" && s.config.PythonSandbox != nil {
		for _, engine := range s.config.NativeEngines {
			if engine.Kind == "clamav" {
				return clamAVFollowup(s.latest)
			}
		}
	}
	return ClamAVFollowup{}
}

// ExtendedClamAV uses the selected case only. For a supplement the original
// comes from owner dialogs and continueScans verifies the signed parent link.
func (s *Service) ExtendedClamAV(parent context.Context, caseID, mode, original, originalKey string) (string, error) {
	s.mu.Lock()
	selected, root, key, pin := s.latest, s.casePath, s.savedKeyPath, s.savedSignature
	offer := s.followupLocked()
	keyRoot := s.config.KeyRoot
	s.mu.Unlock()
	if mode == "" || mode != offer.Mode || selected == nil || caseID != selected.CaseID || root == "" {
		return "", errors.New("extended scan unavailable for this selection")
	}
	if pin == "" {
		if keyRoot == "" || filepath.Base(root) != caseID || !filepath.IsLocal(caseID) || filepath.Base(caseID) != caseID {
			return "", errors.New("selected owner key unavailable")
		}
		key = filepath.Join(keyRoot, caseID+".key")
	}
	roots := []string{root}
	if mode == "SUPPLEMENT" {
		if original == "" || originalKey == "" {
			return "", errors.New("original case and owner key required")
		}
		roots = append(roots, original)
	} else if original != "" || originalKey != "" {
		return "", errors.New("unexpected second case")
	}
	return s.offlineSessionFor(process.WithLongClamAV(parent), "OFFLINE_REANALYSIS", selected, func(ctx context.Context) (*model.Report, string, error) {
		return runGuardedOffline(ctx, s.config, "OFFLINE_REANALYSIS", func(checked context.Context) (*model.Report, string, error) {
			id, signature, err := vault.SignedCaseIdentity(root)
			if err != nil || id != caseID || pin != "" && pin != signature {
				return nil, "", errors.New("selected case identity changed")
			}
			switch mode {
			case "COPY":
				return s.reanalyzeSaved(checked, s.config, root, key)
			case "SUPPLEMENT":
				return s.continueScans(checked, original, originalKey, root, key, true)
			default:
				return s.continueScans(checked, root, key, "", "", true)
			}
		}, roots...)
	})
}
