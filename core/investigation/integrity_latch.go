package investigation

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
)

const latchSuffix = ".integrity-blocked"

// The existence of any directory entry blocks work. Marker contents are never
// parsed, followed, executed or treated as permission to resume an investigation.
// This is local stop-state persistence, not an independent trust anchor.
func integrityLatchPath(c Config) (string, error) {
	if c.ConfigPath == "" {
		return "", nil // embedded/test callers without operator configuration
	}
	absolute, err := filepath.Abs(c.ConfigPath)
	if err != nil {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(absolute)+latchSuffix), nil
}

func inspectIntegrityLatch(path string) (bool, string) {
	if path == "" {
		return false, "MEMORY_ONLY"
	}
	_, err := os.Lstat(path)
	if err == nil {
		return true, "RECORDED_BLOCK"
	}
	if os.IsNotExist(err) {
		parent, parentErr := os.Lstat(filepath.Dir(path))
		if parentErr != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
			return true, "CHECK_FAILED"
		}
		return false, "NO_RECORDED_BLOCK"
	}
	return true, "CHECK_FAILED"
}

func configurationIntegrityBlocked(c Config) bool {
	path, err := integrityLatchPath(c)
	if err != nil {
		return true
	}
	blocked, _ := inspectIntegrityLatch(path)
	return blocked
}

func persistIntegrityLatch(path string) string {
	if path == "" {
		return "MEMORY_ONLY"
	}
	// Exclusive creation makes the first stop decision visible even if the
	// process is killed before flush/ACL work finishes. Never replace, truncate,
	// read or remove an existing entry, including a symlink or malformed marker.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		return "RECORDED_BLOCK"
	}
	if err != nil {
		return "WRITE_FAILED"
	}
	permissionErr := integrity.RestrictFile(path)
	flushErr := file.Sync()
	closeErr := file.Close()
	directoryErr := syncIntegrityLatchDirectory(filepath.Dir(path))
	if errors.Join(permissionErr, flushErr, closeErr, directoryErr) != nil {
		return "WRITE_FAILED"
	}
	return "RECORDED_BLOCK"
}

// integrityBlockedLocked refreshes the local stop record at every public
// analysis gate and status poll. Once observed, removal never clears this
// process's latch. Callers must hold s.mu.
func (s *Service) integrityBlockedLocked() bool {
	if !s.tamperBlocked {
		blocked, status := inspectIntegrityLatch(s.integrityLatch)
		s.integrityPersistence = status
		if blocked {
			s.tamperBlocked = true
			s.progress = "RUNTIME_REVIEW_REQUIRED"
		}
	}
	return s.tamperBlocked
}

func recordIntegrityPersistence(report *model.Report, status string) {
	if report.Host == nil {
		report.Host = map[string]any{}
	}
	report.Host["integrity_persistence"] = status
	switch status {
	case "WRITE_FAILED", "CHECK_FAILED":
		report.Limitations = append(report.Limitations, "Integrity stop-state storage failed or could not be checked. The current process remains blocked, but persistence across a restart is not established. Review from an independently trusted environment is required.")
	case "MEMORY_ONLY":
		report.Limitations = append(report.Limitations, "This embedded invocation has no operator configuration path: integrity stop state is held in memory only and does not survive process exit.")
	case "RECORDED_BLOCK":
		report.Limitations = append(report.Limitations, "A local stop marker blocks new work using this operator configuration across normal restarts. It is not independent host attestation and cannot resist privileged deletion or configuration relocation.")
	}
}

func (s *Service) recordIntegrityPersistence(report *model.Report) {
	s.mu.Lock()
	status := s.integrityPersistence
	s.mu.Unlock()
	recordIntegrityPersistence(report, status)
}
