package investigation

import (
	"bytes"
	"strings"

	"github.com/earendel-dev/guard/core/process"
)

func classifyADBRead(result process.Result) (status, reason string) {
	switch {
	case result.Err != nil && result.Truncated:
		return "FAILED", "ADB read failed or timed out with output over 8 MiB. The bounded prefix was preserved."
	case result.Err != nil:
		return "FAILED", "ADB read failed or timed out. Available output was preserved."
	case result.Truncated:
		return "PARTIAL", "Output exceeded 8 MiB. The bounded prefix was preserved."
	}
	output := bytes.TrimSpace(result.Output)
	if len(output) == 0 {
		return "INCONCLUSIVE", "ADB completed without a usable response. The original output was preserved."
	}
	first, remaining, _ := bytes.Cut(output, []byte{'\n'})
	line := strings.ToLower(string(first[:min(len(first), 128)]))
	if strings.HasPrefix(line, "exception occurred while executing ") {
		first, _, _ = bytes.Cut(bytes.TrimLeft(remaining, " \r\n\t"), []byte{'\n'})
		line = strings.ToLower(string(first[:min(len(first), 128)]))
	}
	// Error words embedded in a complete device report are evidence, not command diagnostics.
	switch {
	case strings.HasPrefix(line, "permission denial:"),
		strings.HasPrefix(line, "permission denied:"),
		strings.TrimSpace(line) == "permission denied",
		strings.HasPrefix(line, "can't find service:"),
		strings.HasPrefix(line, "unknown command:"),
		strings.HasPrefix(line, "unknown option:"),
		strings.HasPrefix(line, "error: unknown option:"),
		strings.HasPrefix(line, "unrecognized option:"),
		strings.HasPrefix(line, "java.lang.securityexception:"),
		strings.HasPrefix(line, "securityexception:"):
		return "NOT_AVAILABLE", "Device denied or does not support this read interface"
	default:
		return "COMPLETED", "Exact allowlisted read command completed"
	}
}

// adbListedPackage reads the package field from a package listing entry.
// The APK path can contain equals signs before the final package delimiter.
func adbListedPackage(field string) string {
	name, ok := strings.CutPrefix(field, "package:")
	if !ok {
		return ""
	}
	if strings.HasPrefix(name, "/") {
		index := strings.LastIndexByte(name, '=')
		if index < 0 {
			return ""
		}
		name = name[index+1:]
	}
	return name
}
