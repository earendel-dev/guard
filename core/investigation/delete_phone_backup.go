package investigation

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/vault"
)

var localCaseID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// DeletePhoneBackupUsing removes only a verified owner-selected phone backup
// case and its key from Guard's configured roots. Imported source paths never
// participate in deletion.
func (s *Service) DeletePhoneBackupUsing(parent context.Context, expectedID string, confirm func() (bool, error)) (bool, error) {
	if !localCaseID.MatchString(expectedID) {
		return false, errors.New("invalid selected backup case")
	}
	ctx, done, err := s.sourceTask(parent, "DELETING_PHONE_BACKUP", false)
	if err != nil {
		return false, err
	}
	defer done()
	s.mu.Lock()
	selected, selectedPath, pinned := s.latest, s.casePath, s.savedSignature
	c := s.config
	s.mu.Unlock()
	if selected == nil || selected.CaseID != expectedID || c.EvidenceRoot == "" || c.KeyRoot == "" {
		return false, errors.New("selected backup case changed")
	}
	evidenceDir, err := resolveDestination(c.EvidenceRoot)
	if err != nil {
		return false, err
	}
	keyDir, err := resolveDestination(c.KeyRoot)
	if err != nil {
		return false, err
	}
	casePath := filepath.Join(evidenceDir, expectedID)
	selectedPath, err = filepath.Abs(selectedPath)
	if err != nil || selectedPath != casePath {
		return false, errors.New("only a backup case in Guard storage can be deleted")
	}
	evidence, err := os.OpenRoot(evidenceDir)
	if err != nil {
		return false, err
	}
	defer evidence.Close()
	keys, err := os.OpenRoot(keyDir)
	if err != nil {
		return false, err
	}
	defer keys.Close()
	caseInfo, err := evidence.Lstat(expectedID)
	if err != nil || !caseInfo.IsDir() {
		return false, errors.New("selected backup case directory is unavailable")
	}
	caseDir, err := evidence.OpenRoot(expectedID)
	if err != nil {
		return false, err
	}
	defer caseDir.Close()
	openedInfo, err := caseDir.Stat(".")
	if err != nil || !os.SameFile(caseInfo, openedInfo) {
		return false, errors.New("selected backup case directory changed")
	}
	keyName := expectedID + ".key"
	keyInfo, err := keys.Lstat(keyName)
	if err != nil || !keyInfo.Mode().IsRegular() {
		return false, errors.New("selected backup key is unavailable")
	}
	opened, report, err := openAuthenticatedReport(ctx, casePath, filepath.Join(keyDir, keyName))
	if err != nil {
		return false, err
	}
	if opened.ID != expectedID || pinned != "" && opened.ManifestSignature() != pinned ||
		report.Acquisition == nil || report.Acquisition.Saved == nil {
		return false, errors.New("selected backup case could not be authenticated")
	}
	switch report.Acquisition.Saved.Format {
	case acquisition.FormatIOSBackup, acquisition.FormatSamsungBackup:
	default:
		return false, errors.New("selected case is not an imported phone backup")
	}
	yes, err := confirm()
	if err != nil || !yes {
		return false, err
	}
	if err = ctx.Err(); err != nil {
		return false, err
	}
	current, err := evidence.Lstat(expectedID)
	if err != nil || !os.SameFile(caseInfo, current) {
		return false, errors.New("backup case changed before deletion")
	}
	current, err = keys.Lstat(keyName)
	if err != nil || !os.SameFile(keyInfo, current) {
		return false, errors.New("backup key changed before deletion")
	}
	id, signature, err := vault.SignedCaseIdentity(casePath)
	if err != nil || id != expectedID || signature != opened.ManifestSignature() {
		return false, errors.New("backup inventory changed before deletion")
	}
	// Remove only verified names through the directory handle. If deletion
	// stops partway, keep the local key and report the storage error.
	for i, entry := range opened.Entries {
		if err = caseDir.Remove(entry.Name + ".sealed"); err != nil {
			return false, err
		}
		if i == 0 {
			s.clearDeletedPhoneBackup(expectedID)
		}
	}
	if err = caseDir.Remove("manifest.json"); err != nil {
		return false, err
	}
	if err = caseDir.Close(); err != nil {
		return false, err
	}
	current, err = evidence.Lstat(expectedID)
	if err != nil || !os.SameFile(caseInfo, current) {
		return false, errors.New("backup directory changed during deletion")
	}
	if err = evidence.Remove(expectedID); err != nil {
		return false, err
	}
	current, err = keys.Lstat(keyName)
	if err != nil || !os.SameFile(keyInfo, current) {
		return false, errors.New("backup key changed during deletion")
	}
	if err = keys.Remove(keyName); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Service) clearDeletedPhoneBackup(caseID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.latest != nil && s.latest.CaseID == caseID {
		s.latest, s.casePath, s.savedSignature, s.savedKeyPath = nil, "", "", ""
	}
	if s.logs != nil && s.logs.caseID == caseID {
		s.logs = nil
		s.logEpoch++
	}
}
