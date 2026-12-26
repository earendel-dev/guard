//go:build !linux

package guard

func newEventBackend() (eventBackend, error) { return nil, nil }
