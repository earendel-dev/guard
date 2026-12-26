//go:build windows

package investigation

// The empty marker's file handle is flushed before returning. Directory fsync
// is not portable on Windows; no sudden-power-loss guarantee is claimed.
func syncIntegrityLatchDirectory(string) error { return nil }
