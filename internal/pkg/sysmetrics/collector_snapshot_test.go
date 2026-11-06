package sysmetrics

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCollectorPublishesCompleteSampleWithItsObservationTimestamp(t *testing.T) {
	c := New().(*collector)
	first := Metrics{CPUPercent: 125, CPUCapacityCores: 0.5, SampleTimeNS: 100, MemoryRSSBytes: 4096, MemoryRSSAvailable: true, MemoryLimitBytes: 8192, MemoryLimitState: MemoryLimitFinite}
	c.sample = func() Metrics { return first }
	c.collect()
	require.Equal(t, first, c.Get(), "publication must retain the sampler's observation time")
	entered, release := make(chan struct{}), make(chan struct{})
	// Independent availability changes belong to one new snapshot, never a
	// mixture of new CPU/time and a previous sample's resident memory or bound.
	next := Metrics{CPUPercent: -1, CPUCapacityCores: 0.25, SampleTimeNS: 50, MemoryLimitState: MemoryLimitUnavailable}
	c.sample = func() Metrics { close(entered); <-release; return next }
	done := make(chan struct{})
	go func() { defer close(done); c.collect() }()
	<-entered
	require.Equal(t, first, c.Get(), "an unfinished observation cannot publish individual fields")
	close(release)
	<-done
	require.Equal(t, next, c.Get(), "a backward wall timestamp and unavailable memory must not inherit stale values")
}
