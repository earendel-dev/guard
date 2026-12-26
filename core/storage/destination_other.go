//go:build !linux

package storage

import (
	"errors"
	"os"
)

func LiveRequired() (bool, error) {
	if liveRequested() {
		return false, errors.New("Live storage policy requires Linux")
	}
	return false, nil
}

func inspectDestination(_ *os.Root, strict bool) (Observation, string, error) {
	if strict {
		return Observation{}, "", errors.New("encrypted USB destination inspection requires Linux")
	}
	return Observation{Policy: "OWNER_SELECTED_NOT_ATTESTED"}, "", nil
}
