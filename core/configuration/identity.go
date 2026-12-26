package configuration

import (
	"errors"
	"os"
	"path/filepath"
)

// OperatorPath retains legacy enrollment and stop markers without rewriting them.
// Conflicting explicit selectors or adjacent configurations require owner review.
func OperatorPath(directory string) (string, error) {
	current, legacy := os.Getenv("GUARD_CONFIG"), os.Getenv("PRESSGUARD_CONFIG")
	if current != "" && legacy != "" && filepath.Clean(current) != filepath.Clean(legacy) {
		return "", errors.New("conflicting current and legacy operator configuration selectors")
	}
	if current != "" {
		return current, nil
	}
	if legacy != "" {
		return legacy, nil
	}
	current = filepath.Join(directory, "guard.config.json")
	legacy = filepath.Join(directory, "pressguard.config.json")
	present := func(path string) (bool, error) {
		for _, candidate := range []string{path, path + ".integrity-blocked"} {
			if _, err := os.Lstat(candidate); err == nil {
				return true, nil
			} else if !os.IsNotExist(err) {
				return false, err
			}
		}
		return false, nil
	}
	a, err := present(current)
	if err != nil {
		return "", err
	}
	b, err := present(legacy)
	if err != nil {
		return "", err
	}
	if a && b {
		return "", errors.New("both current and legacy operator configurations exist; select one explicitly")
	}
	if b {
		return legacy, nil
	}
	return current, nil
}
