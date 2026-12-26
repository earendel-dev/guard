package acquisition

import "context"

type androidQFProgressKey struct{}

// WithAndroidQFProgress reports bytes saved or verified within an import phase.
// The callback receives only counts and a fixed phase identifier.
func WithAndroidQFProgress(ctx context.Context, notify func(phase string, completed, total int64)) context.Context {
	return context.WithValue(ctx, androidQFProgressKey{}, notify)
}

func NotifyAndroidQFProgress(ctx context.Context, phase string, completed, total int64) {
	if notify, ok := ctx.Value(androidQFProgressKey{}).(func(string, int64, int64)); ok && notify != nil {
		notify(phase, completed, total)
	}
}
