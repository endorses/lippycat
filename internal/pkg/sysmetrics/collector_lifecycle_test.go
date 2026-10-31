package sysmetrics

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCollectorConcurrentStartOwnsOneSampleAndStopJoins(t *testing.T) {
	c := New().(*collector)
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Uint64
	c.sample = func() Metrics {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		return Metrics{CPUPercent: 0, MemoryRSSAvailable: true}
	}
	c.Start(context.Background())
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
		c.Stop()
	})
	<-entered
	c.lifecycleMu.Lock()
	generation, ctx := c.done, c.ctx
	c.lifecycleMu.Unlock()
	var starts sync.WaitGroup
	for range 16 {
		starts.Add(1)
		go func() { defer starts.Done(); c.Start(context.Background()) }()
	}
	starts.Wait()
	c.lifecycleMu.Lock()
	actualGeneration := c.done
	c.lifecycleMu.Unlock()
	require.Equal(t, generation, actualGeneration)
	require.EqualValues(t, 1, calls.Load())
	stopped := make(chan struct{})
	go func() { c.Stop(); close(stopped) }()
	<-ctx.Done() // Stop has entered its cancellation/join boundary.
	select {
	case <-stopped:
		t.Fatal("Stop returned while the active sample was blocked")
	default:
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("collector did not join after sample release")
	}
	require.EqualValues(t, 1, calls.Load())
	require.Equal(t, float64(0), c.Get().CPUPercent, "measured zero survives final publication")
	require.True(t, c.Get().MemoryRSSAvailable)
	c.Stop()
}

func TestCollectorRestartClearsPreviousSnapshotAndGeneration(t *testing.T) {
	c := New().(*collector)
	entered := make(chan struct{})
	var firstOnce sync.Once
	c.sample = func() Metrics {
		firstOnce.Do(func() { close(entered) })
		return Metrics{CPUPercent: 73, MemoryRSSBytes: 42, MemoryRSSAvailable: true}
	}
	c.Start(context.Background())
	<-entered
	c.Stop()
	old := c.Get()
	require.Equal(t, float64(73), old.CPUPercent)
	require.Positive(t, old.SampleTimeNS)
	secondEntered, release := make(chan struct{}), make(chan struct{})
	var secondOnce sync.Once
	c.sample = func() Metrics {
		secondOnce.Do(func() { close(secondEntered) })
		<-release
		return Metrics{CPUPercent: -1}
	}
	c.Start(context.Background())
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
		c.Stop()
	})
	<-secondEntered
	pending := c.Get()
	require.Equal(t, float64(-1), pending.CPUPercent)
	require.Zero(t, pending.SampleTimeNS)
	require.False(t, pending.MemoryRSSAvailable)
	close(release)
	c.Stop()
}

func TestCollectorRestartAfterParentCancellation(t *testing.T) {
	c := New().(*collector)
	entered := make(chan struct{}, 2)
	c.sample = func() Metrics {
		select {
		case entered <- struct{}{}:
		default:
		}
		return Metrics{CPUPercent: -1}
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.Start(ctx)
	t.Cleanup(c.Stop)
	t.Cleanup(cancel)
	<-entered
	c.lifecycleMu.Lock()
	oldDone := c.done
	c.lifecycleMu.Unlock()
	cancel()
	<-oldDone
	c.Start(context.Background())
	<-entered
	c.lifecycleMu.Lock()
	newDone := c.done
	c.lifecycleMu.Unlock()
	require.NotEqual(t, oldDone, newDone)
	c.Stop()
}

func TestCollectorCancelledStartDoesNotSample(t *testing.T) {
	c := New().(*collector)
	var calls atomic.Uint64
	c.sample = func() Metrics { calls.Add(1); return Metrics{CPUPercent: 73} }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.Start(ctx)
	c.Stop()
	require.Zero(t, calls.Load())
	require.Equal(t, float64(-1), c.Get().CPUPercent)
	require.Zero(t, c.Get().SampleTimeNS)
}
