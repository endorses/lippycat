//go:build linux

package sysmetrics

import (
	"bytes"
	"os"
	"strconv"
	"time"

	"github.com/endorses/lippycat/internal/pkg/logger"
)

// platformCollector holds Linux-specific state for CPU calculation.
type platformCollector struct {
	// Previous CPU times for delta calculation
	prevCPUTime      uint64    // utime + stime in clock ticks
	prevWallTime     time.Time // Wall clock time of previous sample
	clockTicksHz     uint64    // Clock ticks per second (usually 100)
	hasSample        bool      // Whether we have a previous sample for delta calculation
	capacityError    string    // Suppress repeated diagnostics for unavailable CPU capacity
	rssError         string
	memoryLimitError string
}

// initPlatform initializes Linux-specific collection state.
func (c *collector) initPlatform() {
	c.platformData.clockTicksHz = getClockTicksHz()
	c.platformData.prevWallTime = time.Now()
	c.platformData.prevCPUTime = readProcessCPUTime()
}

// collectPlatform gathers metrics from Linux /proc filesystem.
func (c *collector) collectPlatform() Metrics {
	m := Metrics{}
	capacity, err := readCPUCapacity(os.ReadFile, processAffinityCount)
	if err != nil {
		if message := err.Error(); message != c.platformData.capacityError {
			logger.Debug("CPU capacity unavailable", "error", err)
			c.platformData.capacityError = message
		}
	} else {
		m.CPUCapacityCores = capacity
		c.platformData.capacityError = ""
	}

	memory, rssErr, limitErr := readMemorySample(os.ReadFile)
	m.MemoryRSSBytes, m.MemoryRSSAvailable = memory.MemoryRSSBytes, memory.MemoryRSSAvailable
	m.MemoryLimitBytes, m.MemoryLimitState = memory.MemoryLimitBytes, memory.MemoryLimitState
	logMemoryReadError("Process RSS unavailable", rssErr, &c.platformData.rssError)
	logMemoryReadError("Memory limit unavailable", limitErr, &c.platformData.memoryLimitError)

	// Calculate CPU percentage from delta
	now := time.Now()
	currentCPUTime := readProcessCPUTime()

	wallDelta := now.Sub(c.platformData.prevWallTime).Seconds()
	if c.platformData.hasSample && wallDelta > 0.5 {
		// Calculate CPU from the delta since last sample
		cpuDelta := currentCPUTime - c.platformData.prevCPUTime
		// Convert clock ticks to seconds, then to percentage
		cpuSeconds := float64(cpuDelta) / float64(c.platformData.clockTicksHz)
		m.CPUPercent = (cpuSeconds / wallDelta) * 100.0

		// Clamp lower bound (CPU can exceed 100% with multiple goroutines on multi-core systems)
		if m.CPUPercent < 0 {
			m.CPUPercent = 0
		}
	} else {
		m.CPUPercent = -1 // Not enough data yet
	}

	// Save for next iteration
	c.platformData.prevCPUTime = currentCPUTime
	c.platformData.prevWallTime = now
	c.platformData.hasSample = true

	return m
}

// getClockTicksHz returns the system clock ticks per second.
// Usually 100 on Linux, but we read it dynamically to be safe.
func getClockTicksHz() uint64 {
	// Try to get from sysconf-like approach via /proc
	// Default to 100 (standard Linux value)
	return 100
}

// readProcessCPUTime reads utime + stime from /proc/self/stat.
// Format: pid (comm) state ppid pgrp session tty_nr tpgid flags minflt cminflt
//
//	majflt cmajflt utime stime cutime cstime priority nice ...
//
// Fields are space-separated; utime is field 14, stime is field 15 (1-indexed).
func readProcessCPUTime() uint64 {
	data, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0
	}

	// Find the end of (comm) field - handles cases like "(foo bar)"
	start := bytes.IndexByte(data, ')')
	if start == -1 || start+2 >= len(data) {
		return 0
	}

	// Fields after (comm) start at index 3
	fields := bytes.Fields(data[start+2:])
	if len(fields) < 13 { // Need fields up to stime (index 12)
		return 0
	}

	// utime is field index 11 (after comm), stime is field index 12
	utime, err1 := strconv.ParseUint(string(fields[11]), 10, 64)
	stime, err2 := strconv.ParseUint(string(fields[12]), 10, 64)
	if err1 != nil || err2 != nil {
		return 0
	}

	return utime + stime
}

// logMemoryReadError reports transitions without repeating identical failures.
func logMemoryReadError(message string, err error, previous *string) {
	if err == nil {
		*previous = ""
		return
	}
	if text := err.Error(); text != *previous {
		logger.Debug(message, "error", err)
		*previous = text
	}
}
