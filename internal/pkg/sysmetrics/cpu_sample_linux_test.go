//go:build linux

package sysmetrics

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func cpuStatFixture(command, user, system string) []byte {
	// Eleven fields from state (field 3) through cmajflt (field 13).
	return []byte("123 (" + command + ") S " + strings.Repeat("0 ", 10) + user + " " + system + " 0\n")
}

func cpuAuxFixture(wordBytes int, order binary.ByteOrder, pairs ...[2]uint64) []byte {
	result := make([]byte, len(pairs)*2*wordBytes)
	for i, pair := range pairs {
		for j, value := range pair {
			b := result[(i*2+j)*wordBytes:]
			if wordBytes == 4 {
				order.PutUint32(b, uint32(value))
			} else {
				order.PutUint64(b, value)
			}
		}
	}
	return result
}

func TestProcessCPUCounters(t *testing.T) {
	cases := []struct {
		name    string
		data    []byte
		want    uint64
		invalid bool
	}{
		{"zero", cpuStatFixture("worker", "0", "0"), 0, false},
		{"embedded closing parenthesis", cpuStatFixture("work) er) (x", "37", "5"), 42, false},
		{"max", cpuStatFixture("worker", strconv.FormatUint(math.MaxUint64, 10), "0"), math.MaxUint64, false},
		{"overflow", cpuStatFixture("worker", strconv.FormatUint(math.MaxUint64, 10), "1"), 0, true},
		{"negative user", cpuStatFixture("worker", "-1", "0"), 0, true},
		{"invalid system", cpuStatFixture("worker", "0", "x"), 0, true},
		{"missing command", []byte("123 no-command S 0"), 0, true},
		{"truncated", []byte("123 (worker) S 0"), 0, true},
		{"bad command separator", []byte("123 (worker)S " + strings.Repeat("0 ", 14)), 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readProcessCPUTime(func(path string) ([]byte, error) { require.Equal(t, "/proc/self/stat", path); return tc.data, nil })
			if tc.invalid {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.want, got)
			}
		})
	}
	_, err := readProcessCPUTime(func(string) ([]byte, error) { return nil, os.ErrPermission })
	require.ErrorIs(t, err, os.ErrPermission)
}

func TestAuxiliaryClockTickRate(t *testing.T) {
	for _, wordBytes := range []int{4, 8} {
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			t.Run(fmt.Sprintf("%d-%T", wordBytes, order), func(t *testing.T) {
				valid := cpuAuxFixture(wordBytes, order, [2]uint64{6, 4096}, [2]uint64{17, 250}, [2]uint64{0, 0})
				ticks, err := parseClockTicksHz(valid, wordBytes, order)
				require.NoError(t, err)
				require.EqualValues(t, 250, ticks)
				for name, data := range map[string][]byte{
					"empty":            nil,
					"partial":          valid[:len(valid)-1],
					"unterminated":     cpuAuxFixture(wordBytes, order, [2]uint64{17, 100}),
					"missing rate":     cpuAuxFixture(wordBytes, order, [2]uint64{6, 4096}, [2]uint64{0, 0}),
					"zero":             cpuAuxFixture(wordBytes, order, [2]uint64{17, 0}, [2]uint64{0, 0}),
					"duplicate":        cpuAuxFixture(wordBytes, order, [2]uint64{17, 100}, [2]uint64{17, 100}, [2]uint64{0, 0}),
					"bad terminator":   cpuAuxFixture(wordBytes, order, [2]uint64{17, 100}, [2]uint64{0, 9}),
					"after terminator": cpuAuxFixture(wordBytes, order, [2]uint64{17, 100}, [2]uint64{0, 0}, [2]uint64{6, 4096}),
				} {
					t.Run(name, func(t *testing.T) { _, err := parseClockTicksHz(data, wordBytes, order); require.Error(t, err) })
				}
			})
		}
	}
	_, err := parseClockTicksHz(make([]byte, 12), 3, binary.NativeEndian)
	require.Error(t, err)
	_, err = getClockTicksHz(func(string) ([]byte, error) { return nil, os.ErrPermission })
	require.ErrorIs(t, err, os.ErrPermission)
}

func TestCPUSampleValidityAndRecovery(t *testing.T) {
	var p platformCollector
	ticks := uint64(100)
	var cpuErr, auxErr error
	auxReads := 0
	read := func(path string) ([]byte, error) {
		switch path {
		case "/proc/self/auxv":
			auxReads++
			return cpuAuxFixture(strconv.IntSize/8, binary.NativeEndian, [2]uint64{17, 100}, [2]uint64{0, 0}), auxErr
		case "/proc/self/stat":
			return cpuStatFixture("x)y z", strconv.FormatUint(ticks, 10), "0"), cpuErr
		default:
			t.Fatalf("unexpected path %s", path)
			return nil, nil
		}
	}
	now := time.Unix(100, 0)
	sample := func(delta time.Duration, want float64, fail bool) {
		t.Helper()
		now = now.Add(delta)
		got, err := p.sampleCPU(read, now)
		if fail {
			require.Error(t, err)
		} else {
			require.NoError(t, err)
		}
		require.InDelta(t, want, got, 0.00001)
	}
	auxErr = os.ErrPermission
	sample(0, -1, true)
	require.False(t, p.hasSample)
	auxErr = nil
	sample(time.Second, -1, false)
	require.Equal(t, 2, auxReads)
	ticks = 125
	sample(250*time.Millisecond, -1, false)
	ticks = 150
	sample(250*time.Millisecond, -1, false)
	ticks = 175
	sample(250*time.Millisecond, 100, false) // Short samples did not reset baseline.
	sample(time.Second, 0, false)            // Real measured zero is valid.
	ticks += 300
	sample(time.Second, 300, false)
	cpuErr = os.ErrPermission
	sample(time.Second, -1, true)
	require.False(t, p.hasSample)
	cpuErr = nil
	ticks += 100
	sample(time.Second, -1, false)
	ticks += 100
	sample(time.Second, 100, false)
	ticks = 1
	sample(time.Second, -1, true)
	sample(time.Second, -1, false)
	ticks++
	sample(-time.Second, -1, true)
	sample(time.Second, -1, false)
	ticks += 100
	sample(time.Second, 100, false)
	sample(0, -1, true)
	sample(time.Second, -1, false)
	require.Equal(t, 2, auxReads, "valid process clock rate is immutable and cached")
}

func TestLinuxCPUSampleIndependentOfOtherMetrics(t *testing.T) {
	var c collector
	cpuTicks := "0"
	read := func(path string) ([]byte, error) {
		switch path {
		case "/proc/self/auxv":
			return cpuAuxFixture(strconv.IntSize/8, binary.NativeEndian, [2]uint64{17, 100}, [2]uint64{0, 0}), nil
		case "/proc/self/stat":
			return cpuStatFixture("collector", cpuTicks, "0"), nil
		case "/proc/self/status":
			return []byte("VmRSS:\t0 kB\n"), nil
		case "/proc/self/cgroup":
			return []byte(""), nil
		default:
			return nil, os.ErrNotExist
		}
	}
	now := time.Now()
	affinity := func() (int, error) { return 0, os.ErrPermission }
	first := c.collectLinux(read, affinity, now)
	require.EqualValues(t, -1, first.CPUPercent)
	require.True(t, first.MemoryRSSAvailable)
	require.Zero(t, first.MemoryRSSBytes)
	require.Zero(t, first.CPUCapacityCores)
	cpuTicks = "200"
	next := c.collectLinux(read, affinity, now.Add(time.Second))
	require.EqualValues(t, 200, next.CPUPercent)
	require.True(t, next.MemoryRSSAvailable)
	cpuTicks = "bad"
	failed := c.collectLinux(read, affinity, now.Add(2*time.Second))
	require.EqualValues(t, -1, failed.CPUPercent)
	require.True(t, failed.MemoryRSSAvailable)
	c.initPlatform()
	require.False(t, c.platformData.hasSample)
	require.Zero(t, c.platformData.clockTicksHz)
	cpuTicks = "200"
	require.EqualValues(t, -1, c.collectLinux(read, affinity, now.Add(3*time.Second)).CPUPercent)
}

func TestLiveProcessClockRate(t *testing.T) {
	rate, err := getClockTicksHz(os.ReadFile)
	require.NoError(t, err)
	require.Positive(t, rate)
	_, err = readProcessCPUTime(os.ReadFile)
	require.NoError(t, err)
}
