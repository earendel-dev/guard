package process

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestNetworkIsolation checks real namespace routing where supported and fail-closed elsewhere.
func TestNetworkIsolation(t *testing.T) {
	if runtime.GOOS != "linux" {
		r := RunWithoutNetwork(context.Background(), "unused", nil, nil, 100, time.Second)
		if r.Err == nil {
			t.Fatal("unsupported platform silently allowed networking")
		}
		return
	}
	r := RunWithoutNetwork(context.Background(), "/bin/cat", []string{"/proc/net/route"}, nil, 4096, time.Second)
	if r.Err != nil {
		if os.Geteuid() == 0 {
			t.Fatal(r.Err)
		}
		t.Log("Unprivileged namespace unavailable; child refused without fallback")
		return
	}
	lines := strings.Split(strings.TrimSpace(string(r.Output)), "\n")
	if len(lines) != 1 {
		t.Fatal("child inherited host routes")
	}
}
