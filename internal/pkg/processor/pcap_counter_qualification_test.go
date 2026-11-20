//go:build processor || tap || all

package processor

import (
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPcapCounterFinalizationBoundaries(t *testing.T) {
	for _, reason := range []CallFinalizationReason{CallFinalizationProtocolComplete, CallFinalizationIdleTimeout, CallFinalizationCapacityEviction, CallFinalizationManual} {
		t.Run(string(reason), func(t *testing.T) {
			manager, err := NewPcapWriterManager(DefaultPcapWriterConfig())
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, manager.Close()) })
			var counter *atomic.Uint64
			switch reason {
			case CallFinalizationProtocolComplete:
				counter = &manager.protocolFinalizations
			case CallFinalizationIdleTimeout:
				counter = &manager.idleFinalizations
			case CallFinalizationCapacityEviction:
				counter = &manager.capacityFinalizations
			default:
				counter = &manager.manualFinalizations
			}
			counter.Store(math.MaxUint64 - 1)
			epoch := manager.Telemetry().CounterEpoch
			require.NotEmpty(t, epoch)
			for i, id := range []string{"first", "second"} {
				result, err := manager.FinalizeCall(id, reason)
				require.NoError(t, err)
				require.True(t, result.Finalized)
				require.Equal(t, uint64(math.MaxUint64), counter.Load())
				require.Equal(t, i == 1, manager.Telemetry().CountersSaturated)
				require.Equal(t, epoch, manager.Telemetry().CounterEpoch)
			}
			require.EqualValues(t, 2, manager.Telemetry().Tombstones)
			require.Zero(t, manager.Telemetry().ActiveWriters)
		})
	}
}

func TestPcapCounterCollisionCallbackAndLateSuppression(t *testing.T) {
	for _, boundary := range []string{"collision", "callback", "late suppression"} {
		t.Run(boundary, func(t *testing.T) {
			config := DefaultPcapWriterConfig()
			config.Enabled = true
			config.OutputDir = t.TempDir()
			manager, err := NewPcapWriterManager(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, manager.Close()) })
			writer := &CallPcapWriter{manager: manager, config: config}
			path := filepath.Join(config.OutputDir, "existing.pcap")
			var counter *atomic.Uint64
			var record func()
			switch boundary {
			case "collision":
				require.NoError(t, os.WriteFile(path, []byte("original"), 0600))
				counter = &manager.filenameCollisions
				record = func() {
					file, _, actual, err := writer.openCallPcapFile(path)
					require.NoError(t, err)
					require.NotEqual(t, path, actual)
					require.NoError(t, file.Close())
					original, err := os.ReadFile(path)
					require.NoError(t, err)
					require.Equal(t, []byte("original"), original)
				}
			case "callback":
				counter = &manager.callbackFailures
				config.OnFileClose = func(string) { _ = manager.Telemetry(); panic("counter test") }
				record = func() { writer.notifyFileClosed(path) }
			default:
				counter = &manager.suppressedLatePackets
				result, err := manager.FinalizeCall("closed", CallFinalizationProtocolComplete)
				require.NoError(t, err)
				require.True(t, result.Finalized)
				record = func() {
					_, err := manager.GetOrCreateWriter("closed", "", "")
					require.True(t, IsCallFinalized(err))
				}
			}
			counter.Store(math.MaxUint64 - 1)
			record()
			require.Equal(t, uint64(math.MaxUint64), counter.Load())
			require.False(t, manager.Telemetry().CountersSaturated)
			record()
			require.Equal(t, uint64(math.MaxUint64), counter.Load())
			require.True(t, manager.Telemetry().CountersSaturated)
			require.Zero(t, manager.Telemetry().ActiveWriters)
		})
	}
}

func TestPcapCounterSharedRegistryLifetime(t *testing.T) {
	registry := NewCallLifecycleRegistry(CallLifecycleConfig{TombstoneLimit: 1, TombstoneTTL: time.Hour})
	registry.tombstoneEvictions.Store(math.MaxUint64 - 1)
	first, err := NewPcapWriterManagerWithLifecycle(DefaultPcapWriterConfig(), registry)
	require.NoError(t, err)
	defer func() { require.NoError(t, first.Close()) }()
	require.True(t, registry.Finalize("one", CallFinalizationManual).Finalized)
	require.True(t, registry.Finalize("two", CallFinalizationManual).Finalized)
	before := first.Telemetry()
	require.False(t, before.LifecycleCountersSaturated)
	require.Equal(t, uint64(math.MaxUint64), before.TombstoneCapacityEvictions)
	second, err := NewPcapWriterManagerWithLifecycle(DefaultPcapWriterConfig(), registry)
	require.NoError(t, err)
	defer func() { require.NoError(t, second.Close()) }()
	require.NotEqual(t, before.CounterEpoch, second.Telemetry().CounterEpoch)
	require.Equal(t, before.LifecycleCounterEpoch, second.Telemetry().LifecycleCounterEpoch)
	require.True(t, registry.Finalize("three", CallFinalizationManual).Finalized)
	after := second.Telemetry()
	require.True(t, after.LifecycleCountersSaturated)
	require.False(t, after.CountersSaturated)
	require.Equal(t, uint64(math.MaxUint64), after.TombstoneCapacityEvictions)
	require.EqualValues(t, 1, after.Tombstones)
	admission, err := registry.Admit("active")
	require.NoError(t, err)
	require.EqualValues(t, 1, registry.Telemetry().ActiveCalls)
	admission.Release()
	fresh := NewCallLifecycleRegistry(CallLifecycleConfig{})
	require.NotEqual(t, registry.Telemetry().CounterEpoch, fresh.Telemetry().CounterEpoch)
	require.Zero(t, fresh.Telemetry().TombstoneCapacityEvictions)
	var literal PcapWriterManager
	require.Empty(t, literal.Telemetry().CounterEpoch)
	require.Empty(t, literal.Telemetry().LifecycleCounterEpoch)
	var literalRegistry CallLifecycleRegistry
	require.Empty(t, literalRegistry.Telemetry().CounterEpoch)
}

func TestPcapCounterSnapshotConcurrentOverflow(t *testing.T) {
	manager, err := NewPcapWriterManager(DefaultPcapWriterConfig())
	require.NoError(t, err)
	defer func() { require.NoError(t, manager.Close()) }()
	manager.callbackFailures.Store(math.MaxUint64)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 1000 {
			manager.addCounter(&manager.callbackFailures, 1)
		}
	}()
	for range 1000 {
		snapshot := manager.Telemetry()
		require.Equal(t, uint64(math.MaxUint64), snapshot.CallbackFailures)
		require.NotEmpty(t, snapshot.CounterEpoch)
	}
	wg.Wait()
	require.True(t, manager.Telemetry().CountersSaturated)
}
