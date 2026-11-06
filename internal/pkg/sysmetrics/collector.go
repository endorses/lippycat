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
	// Start begins background metrics collection. Repeated calls while active
	// are harmless; a stopped collector starts with a fresh sample baseline.
	Start(ctx context.Context)

	// Stop cancels collection and waits for the active worker to exit.
	// Repeated calls are harmless.
	Stop()

	// Get returns the most recent metrics snapshot.
	Get() Metrics
}

// collector is the shared implementation structure.
type collector struct {
	mu      sync.RWMutex
	metrics Metrics

	// Lifecycle state has a separate lock: Stop can join an active sample
	// without preventing Get or sample publication from acquiring mu.
	lifecycleMu sync.Mutex
	ctx         context.Context
	cancel      context.CancelFunc
	done        chan struct{}
	// sample is fixed before Start; nil selects the platform sampler. Tests can
	// block it at the actual collection boundary to verify stop/restart ownership.
	sample func() Metrics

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
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if c.done != nil {
		select {
		case <-c.done: // A parent-cancelled generation has already joined.
		default:
			return
		}
	}
	if c.cancel != nil {
		c.cancel()
	}
	c.ctx, c.cancel = context.WithCancel(ctx)
	c.initPlatform()
	c.mu.Lock()
	c.metrics = Metrics{CPUPercent: -1}
	c.mu.Unlock()
	c.done = make(chan struct{})
	go c.collectLoop(c.ctx, c.done)
}

// Stop cancels and joins the sole active collector. Concurrent Start/Stop calls
// serialize ownership; a replacement never shares its predecessor's baseline.
func (c *collector) Stop() {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if c.done == nil {
		return
	}
	c.cancel()
	<-c.done
	c.ctx, c.cancel, c.done = nil, nil, nil
}

// Get returns the most recent metrics snapshot.
func (c *collector) Get() Metrics {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.metrics
}

// collectLoop runs in the background collecting metrics.
func (c *collector) collectLoop(ctx context.Context, done chan struct{}) {
	defer close(done)
	if ctx.Err() != nil {
		return
	}

	// Collect immediately on start
	c.collect()
	if ctx.Err() != nil {
		return
	}

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			c.collect()
		}
	}
}

// collect gathers current metrics from the platform.
func (c *collector) collect() {
	sampleTime := time.Now()
	var m Metrics
	if c.sample != nil {
		m = c.sample()
	} else {
		m = c.collectPlatform()
	}
	if m.SampleTimeNS == 0 {
		m.SampleTimeNS = sampleTime.UnixNano()
	}

	c.mu.Lock()
	c.metrics = m
	c.mu.Unlock()
}
