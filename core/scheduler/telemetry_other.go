//go:build !linux

package scheduler

import "errors"

func readHostCounters(string) (hostCounters, error) {
	return hostCounters{}, errors.New("adaptive native resource telemetry requires the Linux execution environment")
}
