//go:build linux && amd64

package process

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os/exec"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/policy"
)

var errAndroidQFNoFileRows = errors.New("the reviewed folder yielded no usable file paths")

func serveAndroidQFFiles(ctx context.Context, socket *net.UnixListener, output string, plan []androidQFRead, read func(context.Context, policy.Operation) Result, scope *AndroidQFFileScope, observed map[string]bool) error {
	for _, request := range plan {
		root, _ := policy.AndroidQFFileRoot(request.op)
		err := serveAndroidQFRequest(ctx, socket, request.op, 95*time.Second, func(ctx context.Context) ([]byte, error) {
			result := read(ctx, request.op)
			name := "transport-" + strings.ReplaceAll(strings.Trim(root, "/"), "/", "-")
			if len(result.Stderr) != 0 {
				if err := saveQFTransport(output, name+"-stderr.txt", result.Stderr); err != nil {
					return nil, err
				}
			}
			if !result.Truncated && ctx.Err() == nil && absentAndroidQFFolder(result, root) {
				scope.AbsentRoots = append(scope.AbsentRoots, root)
				if len(result.Output) != 0 {
					if err := saveQFTransport(output, name+".txt", result.Output); err != nil {
						return nil, err
					}
				}
				return nil, errAndroidQFNoFileRows
			}
			if len(result.Output) == 0 && !result.Truncated && result.Err == nil && len(result.Stderr) == 0 && ctx.Err() == nil {
				// The stock fallback parses an empty reply as one empty path.
				scope.EmptyRoots = append(scope.EmptyRoots, root)
				return nil, errAndroidQFNoFileRows
			}
			partial := result.Err != nil || result.Truncated || len(result.Stderr) != 0 || ctx.Err() != nil
			normalized := bytes.ReplaceAll(result.Output, []byte("\r\n"), []byte("\n"))
			var validLines []string
			if len(normalized) <= 32<<20 {
				// A failed or truncated read can end in an incomplete path.
				if partial && len(normalized) > 0 && normalized[len(normalized)-1] != '\n' {
					normalized = normalized[:bytes.LastIndexByte(normalized, '\n')+1]
				}
				for line := range strings.SplitSeq(strings.TrimRight(string(normalized), "\n"), "\n") {
					if androidQFSystemPath(line, root) && !observed[line] {
						validLines = append(validLines, line)
						observed[line] = true
					} else {
						partial = true
					}
				}
			}
			if len(result.Output) != 0 && (partial || len(normalized) != len(result.Output) || len(validLines) == 0) {
				if err := saveQFTransport(output, name+".txt", result.Output); err != nil {
					return nil, err
				}
			}
			if len(validLines) == 0 {
				scope.UnavailableRoots = append(scope.UnavailableRoots, root)
				return nil, errAndroidQFNoFileRows
			}
			if partial {
				scope.PartialRoots = append(scope.PartialRoots, root)
			} else {
				scope.AvailableRoots = append(scope.AvailableRoots, root)
			}
			scope.Paths += len(validLines)
			return []byte(strings.Join(validLines, "\n") + "\n"), nil
		})
		if err != nil && !errors.Is(err, errAndroidQFNoFileRows) {
			return err
		}
	}
	return nil
}

// Older ADB transports can combine stdout and stderr and omit the shell exit status.
// Only the exact diagnostic for the requested root counts as an absent folder.
func absentAndroidQFFolder(result Result, root string) bool {
	if len(result.Output)+len(result.Stderr) > 512 {
		return false
	}
	var exit *exec.ExitError
	if result.Err != nil && (!errors.As(result.Err, &exit) || exit.ExitCode() != 1) {
		return false
	}
	output, diagnostic := strings.TrimSpace(string(result.Output)), strings.TrimSpace(string(result.Stderr))
	if output != "" && diagnostic != "" {
		return false
	}
	line := output + diagnostic
	for _, name := range []string{root, strings.TrimSuffix(root, "/")} {
		for _, shown := range []string{name, "'" + name + "'", `"` + name + `"`} {
			if line == "find: "+shown+": No such file or directory" {
				return true
			}
		}
	}
	return false
}

func accountAndroidQFFiles(file string, observed map[string]bool) bool {
	data, err := integrity.ReadFileBounded(file, 32<<20)
	var rows []struct {
		Path string `json:"path"`
	}
	if err != nil || json.Unmarshal(data, &rows) != nil || len(rows) != len(observed) {
		return false
	}
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		if seen[row.Path] || !observed[row.Path] {
			return false
		}
		seen[row.Path] = true
	}
	return true
}

func androidQFSystemPath(name, root string) bool {
	return strings.HasPrefix(name, root) && len(name) > len(root) && path.Clean(name) == name &&
		utf8.ValidString(name) && strings.IndexFunc(name, unicode.IsControl) == -1
}
