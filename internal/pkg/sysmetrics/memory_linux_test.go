//go:build linux

package sysmetrics

import (
	"errors"
	"io/fs"
	"math"
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func memoryFixture(files map[string]string) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		if value, ok := files[path]; ok {
			return []byte(value), nil
		}
		return nil, fs.ErrNotExist
	}
}

func TestMemoryRSSStrictUnitsAndAvailability(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		want         uint64
		failed       bool
	}{
		{"zero", "Name:\tlc\nVmRSS:\t0 kB\n", 0, false},
		{"measured", "VmRSS: 123 kB\n", 123 * 1024, false},
		{"absent", "VmSize: 12 kB\n", 0, true},
		{"unit absent", "VmRSS: 12\n", 0, true},
		{"wrong unit", "VmRSS: 12 KB\n", 0, true},
		{"extra field", "VmRSS: 12 kB extra\n", 0, true},
		{"negative", "VmRSS: -1 kB\n", 0, true},
		{"overflow", "VmRSS: " + strconv.FormatUint(math.MaxUint64/1024+1, 10) + " kB\n", 0, true},
		{"duplicate", "VmRSS: 1 kB\nVmRSS: 2 kB\n", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value, err := readMemoryRSS(memoryFixture(map[string]string{"/proc/self/status": tc.status}))
			require.Equal(t, tc.want, value)
			if tc.failed {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
	_, err := readMemoryRSS(func(string) ([]byte, error) { return nil, fs.ErrPermission })
	require.ErrorIs(t, err, fs.ErrPermission)
}

func TestMemoryLimitVisibleHierarchy(t *testing.T) {
	sentinel := uint64(math.MaxInt64)
	sentinel -= sentinel % uint64(os.Getpagesize())
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  uint64
		state MemoryLimitState
	}{
		{"absent controller", map[string]string{"/proc/self/cgroup": "2:cpu:/worker\n", "/proc/self/mountinfo": ""}, 0, MemoryLimitUnlimited},
		{"v2 finite parent", map[string]string{"/proc/self/cgroup": "0::/parent/child\n", "/proc/self/mountinfo": "1 2 0:1 / /cg rw - cgroup2 cgroup rw\n", "/cg/parent/child/memory.max": "max\n", "/cg/parent/memory.max": "1234\n", "/cg/cgroup.controllers": "memory cpu\n"}, 1234, MemoryLimitFinite},
		{"v2 finite zero", map[string]string{"/proc/self/cgroup": "0::/child\n", "/proc/self/mountinfo": "1 2 0:1 / /cg rw - cgroup2 cgroup rw\n", "/cg/child/memory.max": "0\n", "/cg/cgroup.controllers": "memory\n"}, 0, MemoryLimitFinite},
		{"v2 disabled child inherits", map[string]string{"/proc/self/cgroup": "0::/parent/child\n", "/proc/self/mountinfo": "1 2 0:1 / /cg rw - cgroup2 cgroup rw\n", "/cg/parent/child/cgroup.controllers": "cpu\n", "/cg/parent/memory.max": "400\n", "/cg/cgroup.controllers": "memory\n"}, 400, MemoryLimitFinite},
		{"v2 absent controller unlimited", map[string]string{"/proc/self/cgroup": "0::/child\n", "/proc/self/mountinfo": "1 2 0:1 / /cg rw - cgroup2 cgroup rw\n", "/cg/child/cgroup.controllers": "cpu\n", "/cg/cgroup.controllers": "cpu\n"}, 0, MemoryLimitUnlimited},
		{"v2 escaped bind root", map[string]string{"/proc/self/cgroup": "0::/parent group/child\n", "/proc/self/mountinfo": "1 2 0:1 /parent\\040group /cg\\040mount rw - cgroup2 cgroup rw\n", "/cg mount/child/memory.max": "999\n", "/cg mount/memory.max": "500\n"}, 500, MemoryLimitFinite},
		{"v2 widest visible mount", map[string]string{"/proc/self/cgroup": "0::/parent/child\n", "/proc/self/mountinfo": "1 2 0:1 /parent /bind rw - cgroup2 cgroup rw\n2 3 0:1 / /cg rw - cgroup2 cgroup rw\n", "/cg/parent/child/memory.max": "999\n", "/cg/parent/memory.max": "400\n", "/cg/cgroup.controllers": "memory\n", "/bind/child/memory.max": "999\n", "/bind/memory.max": "700\n"}, 400, MemoryLimitFinite},
		{"hybrid v1 memory wins", map[string]string{"/proc/self/cgroup": "0::/unified\n3:memory:/parent/child\n", "/proc/self/mountinfo": "1 2 0:1 / /cg rw - cgroup cgroup rw,memory\n2 3 0:2 / /cg2 rw - cgroup2 cgroup rw\n", "/cg/parent/child/memory.limit_in_bytes": "900\n", "/cg/parent/memory.limit_in_bytes": "300\n", "/cg/parent/memory.use_hierarchy": "1\n", "/cg/memory.use_hierarchy": "1\n", "/cg/memory.limit_in_bytes": strconv.FormatUint(sentinel, 10), "/cg2/unified/memory.max": "1\n"}, 300, MemoryLimitFinite},
		{"v1 unlimited", map[string]string{"/proc/self/cgroup": "3:memory:/\n", "/proc/self/mountinfo": "1 2 0:1 / /cg rw - cgroup cgroup rw,memory\n", "/cg/memory.limit_in_bytes": strconv.FormatUint(sentinel, 10)}, 0, MemoryLimitUnlimited},
		{"v1 large finite", map[string]string{"/proc/self/cgroup": "3:memory:/\n", "/proc/self/mountinfo": "1 2 0:1 / /cg rw - cgroup cgroup rw,memory\n", "/cg/memory.limit_in_bytes": "4611686018427387905"}, 4611686018427387905, MemoryLimitFinite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limit, state, err := readCgroupMemoryLimit(memoryFixture(tc.files))
			_, version, membershipErr := memoryCgroupMembership(tc.files["/proc/self/cgroup"])
			require.NoError(t, membershipErr)
			if version == 1 && strconv.IntSize != 64 {
				require.Error(t, err)
				require.Zero(t, limit)
				require.Equal(t, MemoryLimitUnavailable, state)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, limit)
			require.Equal(t, tc.state, state)
		})
	}
}

func TestMemoryLimitFailuresUnavailable(t *testing.T) {
	base := map[string]string{"/proc/self/cgroup": "0::/child\n", "/proc/self/mountinfo": "1 2 0:1 / /cg rw - cgroup2 cgroup rw\n", "/cg/child/memory.max": "100\n", "/cg/cgroup.controllers": "memory\n"}
	for _, tc := range []struct {
		name, path, value string
		remove            bool
	}{
		{"membership read", "/proc/self/cgroup", "", true},
		{"mount read", "/proc/self/mountinfo", "", true},
		{"membership malformed", "/proc/self/cgroup", "bad", false},
		{"zero legacy hierarchy", "/proc/self/cgroup", "0:memory:/child", false},
		{"nonzero unified hierarchy", "/proc/self/cgroup", "1::/child", false},
		{"membership traversal", "/proc/self/cgroup", "0::/child/../escape", false},
		{"membership relative", "/proc/self/cgroup", "0::child", false},
		{"duplicate membership", "/proc/self/cgroup", "0::/child\n0::/other", false},
		{"mount malformed", "/proc/self/mountinfo", "bad", false},
		{"unrelated mounted subtree", "/proc/self/mountinfo", "1 2 0:1 /other /cg rw - cgroup2 cgroup rw", false},
		{"namespace parent traversal unavailable", "/proc/self/cgroup", "0::/../outside", false},
		{"unsupported filesystem", "/proc/self/mountinfo", "1 2 0:1 / /cg rw - tmpfs none rw", false},
		{"mount traversal", "/proc/self/mountinfo", "1 2 0:1 / /cg/../escape rw - cgroup2 cgroup rw", false},
		{"invalid escape", "/proc/self/mountinfo", "1 2 0:1 / /cg\\777 rw - cgroup2 cgroup rw", false},
		{"missing advertised limit", "/cg/child/memory.max", "", true},
		{"malformed limit", "/cg/child/memory.max", "one", false},
		{"extra limit fields", "/cg/child/memory.max", "100 200", false},
		{"negative limit", "/cg/child/memory.max", "-1", false},
		{"overflow limit", "/cg/child/memory.max", "18446744073709551616", false},
		{"missing controller proof", "/cg/cgroup.controllers", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := make(map[string]string)
			for k, v := range base {
				files[k] = v
			}
			if tc.remove {
				delete(files, tc.path)
			} else {
				files[tc.path] = tc.value
			}
			limit, state, err := readCgroupMemoryLimit(memoryFixture(files))
			require.Error(t, err)
			require.Zero(t, limit)
			require.Equal(t, MemoryLimitUnavailable, state)
		})
	}
	// A permissions error is not evidence that the controller is disabled.
	read := memoryFixture(base)
	_, state, err := readCgroupMemoryLimit(func(path string) ([]byte, error) {
		if path == "/cg/child/memory.max" {
			return nil, fs.ErrPermission
		}
		return read(path)
	})
	require.Error(t, err)
	require.True(t, errors.Is(err, fs.ErrPermission))
	require.Equal(t, MemoryLimitUnavailable, state)
}

func TestMemorySampleRefreshesAndClearsFailures(t *testing.T) {
	files := map[string]string{"/proc/self/status": "VmRSS: 0 kB\n", "/proc/self/cgroup": "0::/a\n", "/proc/self/mountinfo": "1 2 0:1 / /cg rw - cgroup2 cgroup rw\n", "/cg/a/memory.max": "100\n", "/cg/b/memory.max": "200\n", "/cg/cgroup.controllers": "memory\n"}
	read := memoryFixture(files)
	sample, rssErr, limitErr := readMemorySample(read)
	require.NoError(t, rssErr)
	require.NoError(t, limitErr)
	require.True(t, sample.MemoryRSSAvailable)
	require.Zero(t, sample.MemoryRSSBytes)
	require.EqualValues(t, 100, sample.MemoryLimitBytes)
	files["/proc/self/status"] = "VmRSS: 12 kB\n"
	files["/proc/self/cgroup"] = "0::/b\n"
	sample, rssErr, limitErr = readMemorySample(read)
	require.NoError(t, rssErr)
	require.NoError(t, limitErr)
	require.EqualValues(t, 12*1024, sample.MemoryRSSBytes)
	require.EqualValues(t, 200, sample.MemoryLimitBytes)
	files["/cg/b/memory.max"] = "300\n"
	sample, _, limitErr = readMemorySample(read)
	require.NoError(t, limitErr)
	require.EqualValues(t, 300, sample.MemoryLimitBytes)
	files["/proc/self/mountinfo"] = "1 2 0:1 / /newcg rw - cgroup2 cgroup rw\n"
	files["/newcg/b/memory.max"] = "400\n"
	files["/newcg/cgroup.controllers"] = "memory\n"
	sample, _, limitErr = readMemorySample(read)
	require.NoError(t, limitErr)
	require.EqualValues(t, 400, sample.MemoryLimitBytes)
	files["/proc/self/status"] = "VmRSS: bad kB\n"
	delete(files, "/newcg/b/memory.max")
	sample, rssErr, limitErr = readMemorySample(read)
	require.Error(t, rssErr)
	require.Error(t, limitErr)
	require.False(t, sample.MemoryRSSAvailable)
	require.Zero(t, sample.MemoryRSSBytes)
	require.Zero(t, sample.MemoryLimitBytes)
	require.Equal(t, MemoryLimitUnavailable, sample.MemoryLimitState)
	files["/proc/self/status"] = "VmRSS: 1 kB\n"
	files["/newcg/b/memory.max"] = "max\n"
	sample, rssErr, limitErr = readMemorySample(read)
	require.NoError(t, rssErr)
	require.NoError(t, limitErr)
	require.True(t, sample.MemoryRSSAvailable)
	require.Equal(t, MemoryLimitUnlimited, sample.MemoryLimitState)
}

func TestMemoryLimitPreservesEscapedMountsAndStopsAtVisibleRoot(t *testing.T) {
	files := map[string]string{
		"/proc/self/cgroup":                  "0::/parent group/child \n",
		"/proc/self/mountinfo":               "1 2 0:1 /parent\\040group /cg\\011mount\\134path rw - cgroup2 cgroup rw\n",
		"/cg\tmount\\path/child /memory.max": "max\n",
		"/cg\tmount\\path/memory.max":        "700\n",
		"/memory.max":                        "1\n", // An unrelated parent outside this visible hierarchy.
	}
	read := memoryFixture(files)
	limit, state, err := readCgroupMemoryLimit(func(path string) ([]byte, error) {
		require.NotEqual(t, "/memory.max", path)
		return read(path)
	})
	require.NoError(t, err)
	require.EqualValues(t, 700, limit)
	require.Equal(t, MemoryLimitFinite, state)
}

func TestMemorySampleIndependentAvailability(t *testing.T) {
	files := map[string]string{
		"/proc/self/status":      "VmRSS: bad kB\n",
		"/proc/self/cgroup":      "0::/\n",
		"/proc/self/mountinfo":   "1 2 0:1 / /cg rw - cgroup2 cgroup rw\n",
		"/cg/cgroup.controllers": "memory\n",
	}
	sample, rssErr, limitErr := readMemorySample(memoryFixture(files))
	require.Error(t, rssErr)
	require.NoError(t, limitErr)
	require.False(t, sample.MemoryRSSAvailable)
	require.Equal(t, MemoryLimitUnlimited, sample.MemoryLimitState)
	files["/proc/self/status"] = "VmRSS: 1 kB\n"
	delete(files, "/proc/self/mountinfo")
	sample, rssErr, limitErr = readMemorySample(memoryFixture(files))
	require.NoError(t, rssErr)
	require.Error(t, limitErr)
	require.True(t, sample.MemoryRSSAvailable)
	require.EqualValues(t, 1024, sample.MemoryRSSBytes)
	require.Equal(t, MemoryLimitUnavailable, sample.MemoryLimitState)
}

func TestV1MemoryAncestorApplicability(t *testing.T) {
	if strconv.IntSize != 64 {
		t.Skip("v1 kernel word size cannot be inferred from 32-bit userspace")
	}
	for _, tc := range []struct {
		name, parent, root string
		want               uint64
	}{
		{"nonhierarchical parent does not constrain child", "0", "0", 900},
		{"hierarchical parent constrains child", "1", "0", 300},
		{"hierarchical root constrains child", "1", "1", 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{
				"/proc/self/cgroup":                      "3:memory:/parent/child\n",
				"/proc/self/mountinfo":                   "1 2 0:1 / /cg rw - cgroup cgroup rw,memory\n",
				"/cg/parent/child/memory.limit_in_bytes": "900\n",
				"/cg/parent/child/memory.use_hierarchy":  "0\n", // Own limit still applies.
				"/cg/parent/memory.limit_in_bytes":       "300\n",
				"/cg/parent/memory.use_hierarchy":        tc.parent + "\n",
				"/cg/memory.limit_in_bytes":              "100\n",
				"/cg/memory.use_hierarchy":               tc.root + "\n",
			}
			limit, state, err := readCgroupMemoryLimit(memoryFixture(files))
			require.NoError(t, err)
			require.Equal(t, MemoryLimitFinite, state)
			require.Equal(t, tc.want, limit)
			// Nonapplicable ancestor limit files are not used as evidence.
			if tc.parent == "0" {
				delete(files, "/cg/parent/memory.limit_in_bytes")
				limit, state, err = readCgroupMemoryLimit(memoryFixture(files))
				require.NoError(t, err)
				require.Equal(t, MemoryLimitFinite, state)
				require.Equal(t, tc.want, limit)
			}
		})
	}
}

func TestV1MemoryHierarchyFailuresUnavailable(t *testing.T) {
	if strconv.IntSize != 64 {
		t.Skip("v1 kernel word size cannot be inferred from 32-bit userspace")
	}
	for _, value := range []string{"", "2", "1 extra", "-1", "00"} {
		t.Run(value, func(t *testing.T) {
			files := map[string]string{
				"/proc/self/cgroup":               "3:memory:/child\n",
				"/proc/self/mountinfo":            "1 2 0:1 / /cg rw - cgroup cgroup rw,memory\n",
				"/cg/child/memory.limit_in_bytes": "900\n",
				"/cg/memory.limit_in_bytes":       "100\n",
			}
			if value != "" {
				files["/cg/memory.use_hierarchy"] = value
			}
			limit, state, err := readCgroupMemoryLimit(memoryFixture(files))
			require.Error(t, err)
			require.Zero(t, limit)
			require.Equal(t, MemoryLimitUnavailable, state)
		})
	}
	files := map[string]string{
		"/proc/self/cgroup":               "3:memory:/child\n",
		"/proc/self/mountinfo":            "1 2 0:1 / /cg rw - cgroup cgroup rw,memory\n",
		"/cg/child/memory.limit_in_bytes": "900\n",
	}
	read := memoryFixture(files)
	limit, state, err := readCgroupMemoryLimit(func(path string) ([]byte, error) {
		if path == "/cg/memory.use_hierarchy" {
			return nil, fs.ErrPermission
		}
		return read(path)
	})
	require.ErrorIs(t, err, fs.ErrPermission)
	require.Zero(t, limit)
	require.Equal(t, MemoryLimitUnavailable, state)
}

func TestV1MemorySentinelKernelWordSize(t *testing.T) {
	for _, page := range []uint64{4096, 16384, 65536} {
		value, err := v1MemoryUnlimitedSentinel(64, page)
		require.NoError(t, err)
		require.Equal(t, uint64(math.MaxInt64)-uint64(math.MaxInt64)%page, value)
		_, err = v1MemoryUnlimitedSentinel(32, page)
		require.Error(t, err, "32-bit userspace does not establish kernel word size")
	}
	for _, page := range []uint64{0, 3} {
		_, err := v1MemoryUnlimitedSentinel(64, page)
		require.Error(t, err)
	}
}
