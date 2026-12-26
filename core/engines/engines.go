// Package engines constructs reviewed offline detection commands without destructive options.
package engines

import (
	"context"
	"errors"
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/process"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Config pins an external engine and reviewed rules to operator-selected hashes.
type Config struct {
	Kind        string `json:"kind"`
	Executable  string `json:"executable"`
	SHA256      string `json:"sha256"`
	Rules       string `json:"rules"`
	RulesSHA256 string `json:"rules_sha256"`
}

// Result retains output and engine status independently of any infection conclusion.
type Result struct {
	Kind     string `json:"kind"`
	Status   string `json:"status"`
	Output   string `json:"output"`
	Reason   string `json:"reason"`
	Coverage string `json:"coverage"`
}

// Arguments exposes only offline scanning of host-side copies, never live acquisition.
func Arguments(kind, rules, target, output string) ([]string, error) {
	for _, path := range []string{rules, target} {
		if !filepath.IsAbs(path) || strings.ContainsAny(path, "\x00\r\n") {
			return nil, errors.New("absolute reviewed paths required")
		}
	}
	switch kind {
	case "yara":
		return []string{"--timeout=30", "--max-rules=1000", rules, target}, nil
	case "clamav":
		return []string{"--no-summary", "--max-filesize=32M", "--max-scansize=64M", "--max-recursion=8", "--database=" + rules, target}, nil
	case "mvt-androidqf":
		if !filepath.IsAbs(output) {
			return nil, errors.New("absolute output path required")
		}
		return []string{"--disable-update-check", "--disable-indicator-update-check", "check-androidqf", "--iocs", rules, "--output", output, target}, nil
	case "mvt-ios-backup":
		if !filepath.IsAbs(output) {
			return nil, errors.New("absolute output path required")
		}
		return []string{"--disable-update-check", "--disable-indicator-update-check", "check-backup", "--iocs", rules, "--output", output, target}, nil
	default:
		return nil, errors.New("unapproved engine; AndroidQF live execution requires a separate side-effect review")
	}
}

// Run validates the executable, rules and target before starting a bounded child.
// Only trusted reviewed engines may run; this is not a hostile-binary sandbox.
func Run(ctx context.Context, c Config, target, output string) Result {
	r := Result{Kind: c.Kind, Status: "BLOCKED", Coverage: "INCONCLUSIVE"}
	for _, item := range []struct{ path, hash string }{{c.Executable, c.SHA256}, {c.Rules, c.RulesSHA256}} {
		actual, e := broker.Digest(item.path)
		if e != nil || len(item.hash) != 64 || actual != item.hash {
			r.Reason = "Engine or rules integrity verification failed"
			return r
		}
	}
	info, e := os.Lstat(target)
	if e != nil || info.Mode()&os.ModeSymlink != 0 {
		r.Reason = "Target missing or symlink"
		return r
	}
	if c.Kind == "yara" || c.Kind == "clamav" {
		if !info.Mode().IsRegular() || info.Size() > 32<<20 {
			r.Reason = "Only bounded regular host-side artifacts are supported"
			return r
		}
	}
	args, e := Arguments(c.Kind, c.Rules, target, output)
	if e != nil {
		r.Reason = e.Error()
		return r
	}
	out := process.RunWithoutNetwork(ctx, c.Executable, args, nil, 4<<20, 2*time.Minute)
	r.Output = string(out.Output)
	r.Status = "COMPLETED"
	r.Reason = "Network-isolated engine process completed; database trust and full analysis coverage remain unvalidated"
	if out.Err != nil {
		var exit *exec.ExitError
		if errors.As(out.Err, &exit) && c.Kind == "clamav" && exit.ExitCode() == 1 {
			r.Reason = "ClamAV reported one or more detections; review evidence"
		} else {
			r.Status = "FAILED"
			r.Reason = "Engine failed, timed out or was cancelled"
		}
	}
	if out.Truncated {
		r.Status = "PARTIAL"
		r.Reason = "Engine output exceeded limit; complete coverage cannot be claimed"
	}
	return r
}
