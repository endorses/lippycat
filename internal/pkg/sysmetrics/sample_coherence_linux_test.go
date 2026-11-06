//go:build linux

package sysmetrics

import (
	"encoding/binary"
	"io/fs"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func coherentMetricFiles() map[string]string {
	return map[string]string{
		"/proc/self/auxv":             string(cpuAuxFixture(strconv.IntSize/8, binary.NativeEndian, [2]uint64{17, 100}, [2]uint64{0, 0})),
		"/proc/self/stat":             string(cpuStatFixture("sampler", "0", "0")),
		"/proc/self/status":           "VmRSS: 0 kB\n",
		"/proc/self/cgroup":           "0::/parent/child\n",
		"/proc/self/mountinfo":        "1 2 0:1 / /cg rw - cgroup2 cgroup rw\n",
		"/cg/parent/child/cpu.max":    "150000 100000\n",
		"/cg/parent/cpu.max":          "50000 100000\n",
		"/cg/parent/child/memory.max": "4096\n",
		"/cg/parent/memory.max":       "2048\n",
		"/cg/cgroup.controllers":      "cpu memory\n",
	}
}

func TestLinuxMetricSampleSharesTopologyTimestampAndRefreshesAncestors(t *testing.T) {
	var c collector
	files := coherentMetricFiles()
	reads := make(map[string]int)
	read := func(path string) ([]byte, error) { reads[path]++; return capacityFixture(files)(path) }
	now := time.Unix(100, 0)
	m := c.collectLinux(read, func() (int, error) { return 8, nil }, now)
	require.EqualValues(t, -1, m.CPUPercent)
	require.Equal(t, 0.5, m.CPUCapacityCores)
	require.True(t, m.MemoryRSSAvailable)
	require.Zero(t, m.MemoryRSSBytes)
	require.Equal(t, MemoryLimitFinite, m.MemoryLimitState)
	require.EqualValues(t, 2048, m.MemoryLimitBytes)
	require.Equal(t, now.UnixNano(), m.SampleTimeNS)
	for _, path := range []string{"/proc/self/cgroup", "/proc/self/mountinfo"} {
		require.Equal(t, 2, reads[path], "one shared observation plus an end-of-collection topology check")
	}
	files["/proc/self/stat"] = string(cpuStatFixture("sampler", "100", "0"))
	files["/cg/parent/cpu.max"] = "25000 100000\n"
	files["/cg/parent/memory.max"] = "0\n"
	m = c.collectLinux(read, func() (int, error) { return 8, nil }, now.Add(time.Second))
	require.EqualValues(t, 100, m.CPUPercent, "process CPU units are independent of fractional capacity")
	require.Equal(t, 0.25, m.CPUCapacityCores)
	require.Equal(t, MemoryLimitFinite, m.MemoryLimitState)
	require.Zero(t, m.MemoryLimitBytes, "a measured zero ancestor limit remains finite")
}

func TestLinuxMetricSampleRejectsObservedCgroupMigrationAndRecovers(t *testing.T) {
	for _, changed := range []string{"membership", "mount"} {
		t.Run(changed, func(t *testing.T) {
			var c collector
			files := coherentMetricFiles()
			migrate := true
			read := func(path string) ([]byte, error) {
				data, err := capacityFixture(files)(path)
				if migrate && path == "/cg/parent/child/cpu.max" {
					migrate = false
					if changed == "membership" {
						files["/proc/self/cgroup"] = "0::/new\n"
						files["/cg/new/cpu.max"], files["/cg/new/memory.max"] = "75000 100000", "8192"
					} else {
						files["/proc/self/mountinfo"] = "1 2 0:1 / /other rw - cgroup2 cgroup rw\n"
						for _, suffix := range []string{"parent/child/cpu.max", "parent/cpu.max", "parent/child/memory.max", "parent/memory.max", "cgroup.controllers"} {
							files["/other/"+suffix] = files["/cg/"+suffix]
						}
					}
				}
				return data, err
			}
			now := time.Unix(100, 0)
			m := c.collectLinux(read, func() (int, error) { return 8, nil }, now)
			require.Zero(t, m.CPUCapacityCores)
			require.Equal(t, MemoryLimitUnavailable, m.MemoryLimitState)
			require.Zero(t, m.MemoryLimitBytes)
			require.True(t, m.MemoryRSSAvailable, "process RSS is independent of cgroup membership")
			files["/proc/self/stat"] = string(cpuStatFixture("sampler", "50", "0"))
			m = c.collectLinux(read, func() (int, error) { return 8, nil }, now.Add(time.Second))
			require.EqualValues(t, 50, m.CPUPercent)
			require.Equal(t, MemoryLimitFinite, m.MemoryLimitState)
			if changed == "membership" {
				require.Equal(t, 0.75, m.CPUCapacityCores)
				require.EqualValues(t, 8192, m.MemoryLimitBytes)
			} else {
				require.Equal(t, 0.5, m.CPUCapacityCores)
				require.EqualValues(t, 2048, m.MemoryLimitBytes)
			}
		})
	}
}

func TestLinuxMetricSampleKeepsZeroUnavailableAndClockRegressionDistinct(t *testing.T) {
	var c collector
	files := coherentMetricFiles()
	read := capacityFixture(files)
	affinity := func() (int, error) { return 8, nil }
	now := time.Unix(100, 0)
	first := c.collectLinux(read, affinity, now)
	require.EqualValues(t, -1, first.CPUPercent)
	require.True(t, first.MemoryRSSAvailable)
	delete(files, "/proc/self/status")
	files["/cg/parent/memory.max"] = "invalid"
	backward := now.Add(-time.Second)
	m := c.collectLinux(read, affinity, backward)
	require.EqualValues(t, -1, m.CPUPercent, "a nonpositive interval cannot yield plausible CPU usage")
	require.Equal(t, backward.UnixNano(), m.SampleTimeNS, "timestamp describes this observation, not stale prior wall time")
	require.False(t, m.MemoryRSSAvailable)
	require.Equal(t, MemoryLimitUnavailable, m.MemoryLimitState)
	files["/proc/self/status"] = "VmRSS: 0 kB"
	files["/cg/parent/memory.max"] = "max"
	m = c.collectLinux(read, affinity, now.Add(time.Second))
	require.EqualValues(t, -1, m.CPUPercent, "clock regression invalidated CPU baseline")
	require.True(t, m.MemoryRSSAvailable)
	require.Zero(t, m.MemoryRSSBytes)
	m = c.collectLinux(read, affinity, now.Add(2*time.Second))
	require.Zero(t, m.CPUPercent, "measured zero after recovery is available")
}

func TestCPUCapacityRejectsMalformedMembershipAndControllerWhitespace(t *testing.T) {
	for _, membership := range []string{"0:cpu:/child\n", "2::/child\n", "00::/child\n"} {
		_, _, err := cpuCgroupMembership(membership)
		require.Error(t, err)
	}
	group, version, err := cpuCgroupMembership("0::/child \n")
	require.NoError(t, err)
	require.Equal(t, "/child ", group, "membership paths must not lose legal trailing spaces")
	require.Equal(t, 2, version)
	files := coherentMetricFiles()
	delete(files, "/cg/parent/child/cpu.max")
	files["/cg/parent/child/cgroup.controllers"] = "cpu\tmemory\n"
	_, err = readCPUCapacity(capacityFixture(files), func() (int, error) { return 8, nil })
	require.ErrorIs(t, err, fs.ErrNotExist, "available CPU controller with missing quota remains indeterminate")
}
