// Package sysmetrics provides system metrics collection for CPU and memory usage.
// Used by hunter and TAP nodes to report resource utilization to processors.
package sysmetrics

import (
	"context"
	"sync"
	"time"
)

// MemoryLimitState distinguishes a failed/unavailable read from an observed
// unlimited hierarchy and a finite bound (including an explicit zero bound).
type MemoryLimitState int32

const (
	MemoryLimitUnavailable MemoryLimitState = iota
	MemoryLimitUnlimited
	MemoryLimitFinite
)

// Metrics contains the current system metrics snapshot.
type Metrics struct {
	// CPUPercent is process CPU usage, where 100% means one fully occupied core.
	// It can exceed 100% when multiple cores are used.
	// Returns -1 if unavailable (e.g., on non-Linux platforms).
	CPUPercent float64

	// CPUCapacityCores is the available logical CPU capacity, including visible
	// affinity and cgroup quota limits. Fractional cores are possible; 0 is unknown.
	CPUCapacityCores float64

	// SampleTimeNS is the Unix nanosecond timestamp of this collection, not of a
	// subsequent heartbeat or status query. Zero means no sample is available.
	SampleTimeNS int64

	// MemoryRSSBytes is the process resident set size in bytes.
	MemoryRSSBytes uint64

	// MemoryRSSAvailable distinguishes measured zero from an unavailable sample.
	MemoryRSSAvailable bool

	// MemoryLimitBytes is the memory limit from cgroup.
	// Interpret zero using MemoryLimitState; it can be finite, unlimited or unknown.
	MemoryLimitBytes uint64
	MemoryLimitState MemoryLimitState
}

// Collector collects system metrics in the background.
type Collector interface {
	// Start begins background metrics collection.
	Start(ctx context.Context)

	// Stop halts metrics collection.
	Stop()

	// Get returns the most recent metrics snapshot.
	Get() Metrics
}

// collector is the shared implementation structure.
type collector struct {
	mu      sync.RWMutex
	metrics Metrics

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// Platform-specific fields are in collector_*.go files
	platformData platformCollector
}

// New creates a new Collector.
func New() Collector {
	return &collector{
		metrics: Metrics{
			CPUPercent: -1, // Unavailable until first sample
		},
	}
}

// Start begins background metrics collection.
func (c *collector) Start(ctx context.Context) {
	c.ctx, c.cancel = context.WithCancel(ctx)

	// Initialize platform-specific state
	c.initPlatform()

	c.wg.Add(1)
	go c.collectLoop()
}

// Stop halts metrics collection.
func (c *collector) Stop() {
	if c.cancel != nil {
		c.cancel()
	}
	c.wg.Wait()
}

// Get returns the most recent metrics snapshot.
func (c *collector) Get() Metrics {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.metrics
}

// collectLoop runs in the background collecting metrics.
func (c *collector) collectLoop() {
	defer c.wg.Done()

	// Collect immediately on start
	c.collect()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.collect()
		}
	}
}

// collect gathers current metrics from the platform.
func (c *collector) collect() {
	m := c.collectPlatform()
	m.SampleTimeNS = time.Now().UnixNano()

	c.mu.Lock()
	c.metrics = m
	c.mu.Unlock()
}
