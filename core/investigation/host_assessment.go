package investigation

import (
	"context"
	"github.com/earendel-dev/guard/core/host"
)

// AssessHost serializes host observation with case operations while preserving
// the current report, configuration and integrity latch.
func (s *Service) AssessHost(parent context.Context) (map[string]any, error) {
	ctx, done, err := s.sourceTask(parent, "ASSESSING_HOST", false)
	if err != nil {
		return nil, err
	}
	defer done()
	return host.Assess(ctx), nil
}
