//go:build linux

package sysmetrics

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"time"
)

// readProcessCPUTime distinguishes a measured zero from malformed or unavailable
// counters. The command name may contain spaces and closing parentheses.
func readProcessCPUTime(readFile func(string) ([]byte, error)) (uint64, error) {
	data, err := readFile("/proc/self/stat")
	if err != nil {
		return 0, fmt.Errorf("read process CPU counters: %w", err)
	}
	start, end := bytes.IndexByte(data, '('), bytes.LastIndexByte(data, ')')
	if start < 0 || end <= start || end+1 >= len(data) || data[end+1] != ' ' {
		return 0, fmt.Errorf("malformed process stat command")
	}
	fields := bytes.Fields(data[end+1:])
	if len(fields) < 13 {
		return 0, fmt.Errorf("truncated process CPU counters")
	}
	user, err := strconv.ParseUint(string(fields[11]), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid process user CPU counter: %w", err)
	}
	system, err := strconv.ParseUint(string(fields[12]), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid process system CPU counter: %w", err)
	}
	if user > math.MaxUint64-system {
		return 0, fmt.Errorf("process CPU counter sum overflow")
	}
	return user + system, nil
}

// parseClockTicksHz reads AT_CLKTCK (17). Both entries and the terminating
// AT_NULL pair must be intact; a guessed rate would turn bad input into a
// plausible but incorrect utilization measurement.
func parseClockTicksHz(data []byte, wordBytes int, order binary.ByteOrder) (uint64, error) {
	if (wordBytes != 4 && wordBytes != 8) || len(data) == 0 || len(data)%(2*wordBytes) != 0 {
		return 0, fmt.Errorf("malformed process auxiliary vector framing")
	}
	word := func(b []byte) uint64 {
		if wordBytes == 4 {
			return uint64(order.Uint32(b))
		}
		return order.Uint64(b)
	}
	var ticks uint64
	found, terminated := false, false
	for offset := 0; offset < len(data); offset += 2 * wordBytes {
		tag, value := word(data[offset:]), word(data[offset+wordBytes:])
		if terminated {
			if tag != 0 || value != 0 {
				return 0, fmt.Errorf("data after auxiliary vector terminator")
			}
			continue
		}
		if tag == 0 {
			if value != 0 {
				return 0, fmt.Errorf("malformed auxiliary vector terminator")
			}
			terminated = true
			continue
		}
		if tag != 17 {
			continue
		}
		if found {
			return 0, fmt.Errorf("duplicate auxiliary vector clock tick rate")
		}
		if value == 0 {
			return 0, fmt.Errorf("zero auxiliary vector clock tick rate")
		}
		ticks, found = value, true
	}
	if !terminated {
		return 0, fmt.Errorf("missing auxiliary vector terminator")
	}
	if !found {
		return 0, fmt.Errorf("auxiliary vector clock tick rate unavailable")
	}
	return ticks, nil
}

func getClockTicksHz(readFile func(string) ([]byte, error)) (uint64, error) {
	data, err := readFile("/proc/self/auxv")
	if err != nil {
		return 0, fmt.Errorf("read process auxiliary vector: %w", err)
	}
	return parseClockTicksHz(data, strconv.IntSize/8, binary.NativeEndian)
}

// sampleCPU uses time.Time subtraction, retaining its monotonic reading on real
// samples. Failures invalidate the baseline; short successful intervals leave it
// intact so frequent queries accumulate a measurable observation window.
func (p *platformCollector) sampleCPU(readFile func(string) ([]byte, error), now time.Time) (float64, error) {
	invalidate := func(err error) (float64, error) { p.hasSample = false; return -1, err }
	if p.clockTicksHz == 0 {
		ticks, err := getClockTicksHz(readFile)
		if err != nil {
			return invalidate(err)
		}
		p.clockTicksHz = ticks
	}
	current, err := readProcessCPUTime(readFile)
	if err != nil {
		return invalidate(err)
	}
	if !p.hasSample {
		p.prevCPUTime, p.prevWallTime, p.hasSample = current, now, true
		return -1, nil
	}
	elapsed := now.Sub(p.prevWallTime)
	if current < p.prevCPUTime {
		return invalidate(fmt.Errorf("process CPU counter regressed"))
	}
	if elapsed <= 0 {
		return invalidate(fmt.Errorf("nonpositive process CPU sample interval"))
	}
	if elapsed <= 500*time.Millisecond {
		return -1, nil
	}
	percent := (float64(current-p.prevCPUTime) / float64(p.clockTicksHz)) / elapsed.Seconds() * 100
	p.prevCPUTime, p.prevWallTime = current, now
	return percent, nil
}
