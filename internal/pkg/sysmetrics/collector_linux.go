//go:build linux

package sysmetrics

import (
	"errors"
	"os"
	"time"

	"github.com/endorses/lippycat/internal/pkg/logger"
)

// platformCollector holds Linux-specific state for CPU calculation.
type platformCollector struct {
	// Previous CPU times for delta calculation
	prevCPUTime      uint64    // utime + stime in clock ticks
	prevWallTime     time.Time // Wall clock time of previous sample
	clockTicksHz     uint64    // AT_CLKTCK from this process auxiliary vector
	hasSample        bool      // Whether we have a previous sample for delta calculation
	capacityError    string    // Suppress repeated diagnostics for unavailable CPU capacity
	rssError         string
	memoryLimitError string
	cpuError         string
}

// initPlatform initializes Linux-specific collection state.
func (c *collector) initPlatform() {
	c.platformData = platformCollector{}
}

// collectPlatform gathers metrics from Linux /proc filesystem.
func (c *collector) collectPlatform() Metrics {
	return c.collectLinux(os.ReadFile, processAffinityCount, time.Now())
}

// collectLinux keeps independent CPU, capacity and memory observations testable
// without delaying tests or depending on host cgroup topology.
func (c *collector) collectLinux(readFile func(string) ([]byte, error), affinity func() (int, error), now time.Time) Metrics {
	m := Metrics{CPUPercent: -1, SampleTimeNS: now.UnixNano()}
	cpu, cpuErr := c.platformData.sampleCPU(readFile, now)
	m.CPUPercent = cpu
	logMetricReadError("Process CPU unavailable", cpuErr, &c.platformData.cpuError)

	topology := newCgroupSampleReader(readFile)
	capacity, err := readCPUCapacity(topology.read, affinity)
	memory, rssErr, limitErr := readMemorySample(topology.read)
	if topologyErr := topology.verify(); topologyErr != nil {
		// Process CPU/RSS are independent of membership. Capacity and limits
		// cannot claim a coherent hierarchy if the observed topology moved.
		err, limitErr = errors.Join(err, topologyErr), errors.Join(limitErr, topologyErr)
		memory.MemoryLimitBytes, memory.MemoryLimitState = 0, MemoryLimitUnavailable
	}
	if err != nil {
		if message := err.Error(); message != c.platformData.capacityError {
			logger.Debug("CPU capacity unavailable", "error", err)
			c.platformData.capacityError = message
		}
	} else {
		m.CPUCapacityCores = capacity
		c.platformData.capacityError = ""
	}

	m.MemoryRSSBytes, m.MemoryRSSAvailable = memory.MemoryRSSBytes, memory.MemoryRSSAvailable
	m.MemoryLimitBytes, m.MemoryLimitState = memory.MemoryLimitBytes, memory.MemoryLimitState
	logMetricReadError("Process RSS unavailable", rssErr, &c.platformData.rssError)
	logMetricReadError("Memory limit unavailable", limitErr, &c.platformData.memoryLimitError)

	return m
}

// logMetricReadError reports transitions without repeating identical failures.
func logMetricReadError(message string, err error, previous *string) {
	if err == nil {
		*previous = ""
		return
	}
	if text := err.Error(); text != *previous {
		logger.Debug(message, "error", err)
		*previous = text
	}
}
