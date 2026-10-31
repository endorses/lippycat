//go:build linux

package sysmetrics

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// readMemorySample obtains a fresh, independent memory snapshot. A failed read
// never inherits an earlier RSS or limit. The two measurements can fail independently.
func readMemorySample(readFile func(string) ([]byte, error)) (Metrics, error, error) {
	var m Metrics
	rss, rssErr := readMemoryRSS(readFile)
	if rssErr == nil {
		m.MemoryRSSBytes, m.MemoryRSSAvailable = rss, true
	}
	limit, state, limitErr := readCgroupMemoryLimit(readFile)
	if limitErr == nil {
		m.MemoryLimitBytes, m.MemoryLimitState = limit, state
	}
	return m, rssErr, limitErr
}

func readMemoryRSS(readFile func(string) ([]byte, error)) (uint64, error) {
	data, err := readFile("/proc/self/status")
	if err != nil {
		return 0, fmt.Errorf("read process memory status: %w", err)
	}
	var rss uint64
	found := false
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "VmRSS:" {
			continue
		}
		if found || len(fields) != 3 || fields[2] != "kB" {
			return 0, fmt.Errorf("malformed process VmRSS")
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || value > math.MaxUint64/1024 {
			return 0, fmt.Errorf("invalid process VmRSS value")
		}
		rss, found = value*1024, true
	}
	if !found {
		return 0, fmt.Errorf("process VmRSS unavailable")
	}
	return rss, nil
}

type memoryCgroupMount struct {
	root, point, dir string
	version          int
}

func memoryCgroupMembership(contents string) (string, int, error) {
	var unified, legacy string
	for _, line := range strings.Split(contents, "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			return "", 0, fmt.Errorf("malformed memory cgroup membership")
		}
		hierarchy, err := strconv.ParseUint(parts[0], 10, 64)
		if err != nil || strconv.FormatUint(hierarchy, 10) != parts[0] || !cleanAbsolutePath(parts[2]) || hierarchy == 0 && parts[1] != "" || hierarchy != 0 && parts[1] == "" {
			return "", 0, fmt.Errorf("invalid memory cgroup membership fields")
		}
		if parts[0] == "0" && parts[1] == "" {
			if unified != "" {
				return "", 0, fmt.Errorf("duplicate unified memory cgroup membership")
			}
			unified = parts[2]
		} else if containsController(parts[1], "memory", ",") {
			if legacy != "" {
				return "", 0, fmt.Errorf("duplicate legacy memory cgroup membership")
			}
			legacy = parts[2]
		}
	}
	if legacy != "" {
		return legacy, 1, nil
	}
	if unified != "" {
		return unified, 2, nil
	}
	return "", 0, nil
}

func findMemoryCgroupMount(contents, group string, version int) (memoryCgroupMount, error) {
	var best memoryCgroupMount
	for _, line := range strings.Split(strings.TrimSpace(contents), "\n") {
		parts := strings.SplitN(line, " - ", 2)
		if len(parts) != 2 {
			return best, fmt.Errorf("malformed memory mountinfo")
		}
		before, after := strings.Fields(parts[0]), strings.Fields(parts[1])
		if len(before) < 6 || len(after) < 3 {
			return best, fmt.Errorf("malformed memory mountinfo fields")
		}
		if version == 2 && after[0] != "cgroup2" || version == 1 && (after[0] != "cgroup" || !containsController(after[2], "memory", ",")) {
			continue
		}
		root, err := unescapeMountPath(before[3])
		if err != nil {
			return best, err
		}
		point, err := unescapeMountPath(before[4])
		if err != nil {
			return best, err
		}
		if !cleanAbsolutePath(root) || !cleanAbsolutePath(point) {
			return best, fmt.Errorf("invalid memory cgroup mount path")
		}
		if root != "/" && group != root && !strings.HasPrefix(group, root+"/") {
			continue
		}
		rel, err := filepath.Rel(root, group)
		if err != nil {
			return best, fmt.Errorf("resolve memory cgroup membership: %w", err)
		}
		if best.point == "" || len(root) < len(best.root) {
			best = memoryCgroupMount{root: root, point: point, dir: filepath.Join(point, rel), version: version}
		}
	}
	if best.point == "" {
		return best, fmt.Errorf("memory cgroup mount unavailable")
	}
	return best, nil
}

func readCgroupMemoryLimit(readFile func(string) ([]byte, error)) (uint64, MemoryLimitState, error) {
	membership, err := readFile("/proc/self/cgroup")
	if err != nil {
		return 0, MemoryLimitUnavailable, fmt.Errorf("read memory cgroup membership: %w", err)
	}
	mountinfo, err := readFile("/proc/self/mountinfo")
	if err != nil {
		return 0, MemoryLimitUnavailable, fmt.Errorf("read memory cgroup mounts: %w", err)
	}
	group, version, err := memoryCgroupMembership(string(membership))
	if err != nil {
		return 0, MemoryLimitUnavailable, err
	}
	if version == 0 {
		return 0, MemoryLimitUnlimited, nil
	}
	mount, err := findMemoryCgroupMount(string(mountinfo), group, version)
	if err != nil {
		return 0, MemoryLimitUnavailable, err
	}
	state, limit := MemoryLimitUnlimited, uint64(0)
	for dir := mount.dir; ; dir = filepath.Dir(dir) {
		applies := true
		if mount.version == 1 && dir != mount.dir {
			data, err := readFile(filepath.Join(dir, "memory.use_hierarchy"))
			if err != nil {
				return 0, MemoryLimitUnavailable, fmt.Errorf("read memory hierarchy applicability at %s: %w", dir, err)
			}
			switch strings.TrimSpace(string(data)) {
			case "0":
				applies = false
			case "1":
			default:
				return 0, MemoryLimitUnavailable, fmt.Errorf("invalid memory hierarchy applicability at %s", dir)
			}
		}
		var value uint64
		var finite bool
		if applies {
			value, finite, err = readMemoryLimitAt(readFile, dir, mount)
		}
		if err != nil {
			return 0, MemoryLimitUnavailable, err
		}
		if finite && (state != MemoryLimitFinite || value < limit) {
			state, limit = MemoryLimitFinite, value
		}
		if dir == mount.point {
			break
		}
	}
	return limit, state, nil
}

func readMemoryLimitAt(readFile func(string) ([]byte, error), dir string, mount memoryCgroupMount) (uint64, bool, error) {
	name := "memory.max"
	if mount.version == 1 {
		name = "memory.limit_in_bytes"
	}
	data, err := readFile(filepath.Join(dir, name))
	if err != nil {
		if mount.version == 2 && errors.Is(err, fs.ErrNotExist) {
			controllers, controllerErr := readFile(filepath.Join(dir, "cgroup.controllers"))
			if controllerErr != nil {
				return 0, false, fmt.Errorf("read memory controller availability at %s: %w", dir, controllerErr)
			}
			// The actual hierarchy root has no memory.max. Missing limits below it
			// are normal only when the memory controller is not available there.
			if dir == mount.point && mount.root == "/" || !containsController(strings.Join(strings.Fields(string(controllers)), " "), "memory", " ") {
				return 0, false, nil
			}
		}
		return 0, false, fmt.Errorf("read memory limit at %s: %w", dir, err)
	}
	text := strings.TrimSpace(string(data))
	if mount.version == 2 && text == "max" {
		return 0, false, nil
	}
	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("invalid memory limit at %s: %w", dir, err)
	}
	if mount.version == 1 {
		unlimited, err := v1MemoryUnlimitedSentinel(strconv.IntSize, uint64(os.Getpagesize()))
		if err != nil {
			return 0, false, err
		}
		if value == unlimited {
			return 0, false, nil
		}
	}
	return value, true, nil
}

// A 64-bit process requires a 64-bit kernel. A 32-bit process can run on either
// kernel ABI, so its Go int width cannot identify the v1 kernel page-counter
// sentinel safely. V1 limits are unavailable in that ambiguous configuration;
// RSS and cgroup v2 sampling remain supported.
func v1MemoryUnlimitedSentinel(userBits int, pageSize uint64) (uint64, error) {
	if userBits != 64 {
		return 0, fmt.Errorf("cgroup v1 memory limits unavailable for ambiguous kernel word size")
	}
	if pageSize == 0 || pageSize&(pageSize-1) != 0 {
		return 0, fmt.Errorf("invalid kernel page size for cgroup v1 memory limit")
	}
	return uint64(math.MaxInt64) - uint64(math.MaxInt64)%pageSize, nil
}
