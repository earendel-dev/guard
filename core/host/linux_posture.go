package host

import (
	"context"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/integrity"
)

type HostObservation struct {
	ID     string `json:"id"`
	Source string `json:"source"`
	Status string `json:"status"`
	Value  string `json:"value,omitempty"`
}

type linuxProbe struct {
	id, path string
	limit    int
	numeric  bool
}

var linuxProbes = []linuxProbe{
	{"kernel", "/proc/sys/kernel/osrelease", 4096, false},
	{"distribution", "/etc/os-release", 65536, false},
	{"mounts", "/proc/mounts", 262144, false},
	{"kernel_modules", "/proc/modules", 262144, false},
	{"apparmor", "/sys/module/apparmor/parameters/enabled", 64, false},
	{"selinux", "/sys/fs/selinux/enforce", 64, true},
	{"lockdown", "/sys/kernel/security/lockdown", 256, false},
	{"active_lsm", "/sys/kernel/security/lsm", 4096, false},
	{"kernel_taint", "/proc/sys/kernel/tainted", 64, true},
	{"aslr", "/proc/sys/kernel/randomize_va_space", 64, true},
	{"module_loading_disabled", "/proc/sys/kernel/modules_disabled", 64, true},
	{"unprivileged_bpf_disabled", "/proc/sys/kernel/unprivileged_bpf_disabled", 64, true},
	{"kernel_pointer_restriction", "/proc/sys/kernel/kptr_restrict", 64, true},
	{"dmesg_restriction", "/proc/sys/kernel/dmesg_restrict", 64, true},
	{"ptrace_scope", "/proc/sys/kernel/yama/ptrace_scope", 64, true},
	{"uptime", "/proc/uptime", 128, false},
	{"boot_id", "/proc/sys/kernel/random/boot_id", 128, false},
}

// collectLinuxPosture accepts no caller-controlled paths or commands. Values are
// observations, not pass/fail security decisions or independent trust claims.
func collectLinuxPosture(ctx context.Context, read func(string, int64) ([]byte, error)) []HostObservation {
	rows := make([]HostObservation, 0, len(linuxProbes)+7)
	for _, probe := range linuxProbes {
		row := HostObservation{ID: probe.id, Source: probe.path, Status: "NOT_AVAILABLE"}
		if ctx.Err() != nil {
			row.Status = "CANCELLED"
			rows = append(rows, row)
			continue
		}
		raw, err := read(probe.path, int64(probe.limit))
		if err != nil && probe.id == "distribution" && ctx.Err() == nil {
			row.Source = "/usr/lib/os-release"
			raw, err = read(row.Source, int64(probe.limit))
		}
		if ctx.Err() != nil {
			row.Status = "CANCELLED"
		} else if err == nil {
			text := strings.TrimSpace(string(raw))
			if len(raw) > probe.limit {
				row.Status = "LIMIT_EXCEEDED"
			} else if text == "" || strings.ContainsRune(text, 0) || !utf8.Valid(raw) {
				row.Status = "INVALID"
			} else {
				row.Status = "OBSERVED"
				row.Value = text
				if probe.numeric {
					if _, err := strconv.ParseUint(text, 10, 64); err != nil {
						row.Status = "INVALID"
						row.Value = ""
					}
				}
			}
		}
		rows = append(rows, row)
	}
	for _, id := range []string{"secure_boot", "tpm_measured_boot", "security_update_status", "firewall_policy", "active_remote_sessions", "privileged_process_inventory", "module_signature_verification"} {
		rows = append(rows, HostObservation{ID: id, Source: "NOT_IMPLEMENTED", Status: "UNKNOWN"})
	}
	return rows
}

func assessLinux(ctx context.Context, r map[string]any) {
	rows := collectLinuxPosture(ctx, integrity.ReadFileBounded)
	r["posture_schema"] = 1
	r["observed_at"] = time.Now().UTC()
	r["checks"] = rows
	for _, row := range rows {
		if row.Status != "OBSERVED" {
			continue
		}
		switch row.ID {
		case "kernel":
			r["kernel"] = row.Value
			if strings.Contains(strings.ToLower(row.Value), "microsoft") {
				r["mode"] = "WSL2"
				r["windows_host_assessment"] = "NOT_AVAILABLE"
			}
		case "distribution", "mounts", "kernel_modules", "apparmor", "selinux":
			r[row.ID] = row.Value
		}
	}
}
