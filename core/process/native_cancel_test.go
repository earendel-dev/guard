package process

import (
	"context"
	"errors"
	"testing"
)

func TestCancelledNativeRequestDoesNotStartProvenanceOrRuntimeSetup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := RunNativeSandbox(ctx, SandboxConfig{}, NativeRequest{Kind: "yara", Artifacts: map[string][]byte{"fixture.txt": []byte("fixture")}})
	if !errors.Is(result.Err, context.Canceled) || len(result.Output) != 0 {
		t.Fatal("cancelled work entered runtime setup", result.Err)
	}
}
