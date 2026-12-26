package host

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestLinuxPostureExplicitUnavailableInvalidAndBounded(t *testing.T) {
	rows := collectLinuxPosture(context.Background(), func(path string, limit int64) ([]byte, error) {
		switch path {
		case "/proc/sys/kernel/osrelease":
			return []byte("6.6-microsoft-standard-WSL2\n"), nil
		case "/usr/lib/os-release":
			return []byte("ID=synthetic"), nil
		case "/proc/sys/kernel/tainted":
			return []byte("not a number"), nil
		case "/proc/sys/kernel/randomize_va_space":
			return []byte("2\n"), nil
		case "/proc/modules":
			return []byte(strings.Repeat("x", int(limit)+1)), nil
		default:
			return nil, errors.New("denied")
		}
	})
	seen := map[string]HostObservation{}
	for _, row := range rows {
		seen[row.ID] = row
	}
	if seen["distribution"].Value != "ID=synthetic" || seen["distribution"].Source != "/usr/lib/os-release" {
		t.Fatal("fixed regular-file distribution fallback lost", rows)
	}
	if seen["kernel"].Status != "OBSERVED" || seen["kernel_taint"].Status != "INVALID" || seen["aslr"].Value != "2" || seen["kernel_modules"].Status != "LIMIT_EXCEEDED" || seen["lockdown"].Status != "NOT_AVAILABLE" || seen["secure_boot"].Status != "UNKNOWN" {
		t.Fatal(rows)
	}
}

func TestLinuxPostureCancelledDoesNotReadOrInventPassedChecks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rows := collectLinuxPosture(ctx, func(string, int64) ([]byte, error) { t.Fatal("cancelled observation read filesystem"); return nil, nil })
	for _, row := range rows {
		if row.Status != "CANCELLED" && row.Status != "UNKNOWN" {
			t.Fatal(row)
		}
	}
}
