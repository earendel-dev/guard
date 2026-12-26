//go:build linux

package scheduler

import (
	"errors"
	"math"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/storage"
)

func memoryAvailable(raw []byte) (int, error) {
	found := false
	var value uint64
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == "MemAvailable:" {
			if found || len(fields) != 3 || fields[2] != "kB" {
				return 0, errors.New("invalid memory telemetry")
			}
			var err error
			value, err = strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return 0, err
			}
			found = true
		}
	}
	if !found || value < 1024 || value/1024 > 1<<30 {
		return 0, errors.New("available memory telemetry missing or implausible")
	}
	return int(value / 1024), nil
}

func cpuCounters(raw []byte) (uint64, uint64, bool) {
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "cpu" {
			continue
		}
		if len(fields) < 5 || len(fields) > 11 {
			return 0, 0, false
		}
		var total, idle uint64
		for i, field := range fields[1:] {
			if i >= 8 {
				break
			}
			value, err := strconv.ParseUint(field, 10, 64)
			if err != nil || math.MaxUint64-total < value {
				return 0, 0, false
			}
			total += value
			if i == 3 || i == 4 {
				if math.MaxUint64-idle < value {
					return 0, 0, false
				}
				idle += value
			}
		}
		return total, idle, true
	}
	return 0, 0, false
}

func memoryStall(raw []byte) *float64 {
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "full" {
			continue
		}
		for _, field := range fields[1:] {
			if strings.HasPrefix(field, "avg10=") {
				value, err := strconv.ParseFloat(strings.TrimPrefix(field, "avg10="), 64)
				if err == nil && !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0 && value <= 100 {
					return &value
				}
				return nil
			}
		}
	}
	return nil
}

// cgroupHeadroom applies a visible v2 memory constraint; unsupported/missing controller data stays unknown.
func cgroupHeadroom(available int) int {
	raw, err := integrity.ReadFileBounded("/proc/self/cgroup", 16<<10)
	if err != nil {
		return available
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "0::/") {
			continue
		}
		relative := strings.TrimPrefix(line, "0::/")
		if strings.Contains(relative, "..") || strings.ContainsAny(relative, "\\\x00") {
			return available
		}
		root := filepath.Join("/sys/fs/cgroup", relative)
		for depth := 0; depth < 64; depth++ {
			maximum, e1 := integrity.ReadFileBounded(filepath.Join(root, "memory.max"), 4096)
			current, e2 := integrity.ReadFileBounded(filepath.Join(root, "memory.current"), 4096)
			if e1 == nil && e2 == nil && strings.TrimSpace(string(maximum)) != "max" {
				limit, e1 := strconv.ParseUint(strings.TrimSpace(string(maximum)), 10, 64)
				used, e2 := strconv.ParseUint(strings.TrimSpace(string(current)), 10, 64)
				if e1 == nil && e2 == nil {
					if used >= limit {
						return 0
					}
					free := (limit - used) >> 20
					if free < uint64(available) {
						available = int(free)
					}
				}
			}
			if root == "/sys/fs/cgroup" {
				break
			}
			parent := filepath.Dir(root)
			if parent == root || !strings.HasPrefix(parent, "/sys/fs/cgroup") {
				break
			}
			root = parent
		}
		return available
	}
	return available
}

func readHostCounters(storagePath string) (hostCounters, error) {
	var result hostCounters
	if !filepath.IsAbs(storagePath) {
		return result, errors.New("absolute evidence storage path required for telemetry")
	}
	raw, err := integrity.ReadFileBounded("/proc/meminfo", 64<<10)
	if err != nil {
		return result, err
	}
	result.availableMiB, err = memoryAvailable(raw)
	if err != nil {
		return result, err
	}
	result.availableMiB = cgroupHeadroom(result.availableMiB)
	raw, err = integrity.ReadFileBounded("/proc/stat", 256<<10)
	if err == nil {
		result.cpuTotal, result.cpuIdle, result.cpuKnown = cpuCounters(raw)
	}
	raw, err = integrity.ReadFileBounded("/proc/pressure/memory", 4096)
	if err == nil {
		result.memoryStall = memoryStall(raw)
	}
	bytes, err := storage.AvailableBytes(storagePath)
	if err != nil {
		return result, err
	}
	free := bytes >> 20
	result.diskMiB = &free
	return result, nil
}
