//go:build hunter || all

package stats

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestCollectorCumulativeCountersAndAggregateSaturateWithLifetime(t *testing.T) {
	for _, field := range []string{"captured", "matched", "forwarded", "dropped", "retired", "refused", "capture", "analysis", "queue", "unsupported", "transport"} {
		t.Run(field, func(t *testing.T) {
			c := New()
			switch field {
			case "captured":
				c.packetsCaptured.Store(math.MaxUint64 - 1)
				c.IncrementCaptured()
				c.IncrementCaptured()
			case "matched":
				c.packetsMatched.Store(math.MaxUint64 - 1)
				c.IncrementMatched()
				c.IncrementMatched()
			case "forwarded":
				c.packetsForwarded.Store(math.MaxUint64 - 1)
				c.IncrementForwarded(2)
			case "dropped":
				c.packetsDropped.Store(math.MaxUint64 - 1)
				c.IncrementDropped(2)
			case "retired":
				c.retirementDiscards.Store(math.MaxUint64 - 1)
				c.IncrementRetirementDiscards(2)
			case "refused":
				c.batchQueueRefusedPacketProducts.Store(math.MaxUint64 - 1)
				c.RecordBatchQueueRefusedPacketProducts(2)
			case "capture":
				c.captureLosses.Store(math.MaxUint64 - 1)
				c.IncrementCaptureLoss(2)
			case "analysis":
				c.analysisLosses.Store(math.MaxUint64 - 1)
				c.IncrementAnalysisLoss(2)
			case "queue":
				c.queueLosses.Store(math.MaxUint64 - 1)
				c.IncrementQueueLoss(2)
			case "unsupported":
				c.unsupportedKindLosses.Store(math.MaxUint64 - 1)
				c.IncrementUnsupportedKindLoss(2)
			case "transport":
				c.transportLosses.Store(math.MaxUint64 - 1)
				c.IncrementTransportLoss(2)
			}
			s := c.ToProto(0)
			values := map[string]uint64{"captured": s.PacketsCaptured, "matched": s.PacketsMatched, "forwarded": s.PacketsForwarded, "dropped": s.BatchChannelDrops, "retired": s.GetRetirementDiscards(), "refused": s.GetBatchQueueRefusedPacketProducts(), "capture": s.CaptureLosses, "analysis": s.AnalysisLosses, "queue": s.QueueLosses, "unsupported": s.UnsupportedKindLosses, "transport": s.TransportLosses}
			require.Equal(t, uint64(math.MaxUint64), values[field])
			require.NotEmpty(t, s.CounterEpoch)
			require.NotNil(t, s.CountersSaturated)
			require.True(t, *s.CountersSaturated)
			c.IncrementForwarded(0)
			require.Equal(t, s.CounterEpoch, c.ToProto(0).CounterEpoch)
			require.True(t, c.ToProto(0).GetCountersSaturated())
			require.NotEqual(t, s.CounterEpoch, New().ToProto(0).CounterEpoch)
		})
	}
	c := New()
	c.IncrementDropped(math.MaxUint64 - 1)
	c.IncrementRetirementDiscards(2)
	s := c.ToProto(0)
	require.Equal(t, uint64(math.MaxUint64), s.PacketsDropped)
	require.Equal(t, uint64(math.MaxUint64-1), s.BatchChannelDrops)
	require.True(t, s.GetCountersSaturated(), "aggregate overflow also qualifies the source snapshot")
}

func overflowBuffer(t *testing.T) *capture.PacketBuffer {
	t.Helper()
	b, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{RegularCapacity: 1, SIPCapacity: 1, OutputCapacity: 1})
	require.NoError(t, err)
	t.Cleanup(b.Close)
	for range 16 {
		if !b.Send(capture.PacketInfo{Packet: gopacket.NewPacket([]byte{0}, layers.LayerTypeEthernet, gopacket.Default)}) {
			break
		}
	}
	require.Equal(t, int64(1), b.Snapshot().RegularDropped)
	return b
}

func TestBufferReplacementRetainsFinalTailAndConcurrentObservationNeverRecounts(t *testing.T) {
	c := New()
	first, second := overflowBuffer(t), overflowBuffer(t)
	var active atomic.Pointer[capture.PacketBuffer]
	active.Store(first)
	read := active.Load
	require.EqualValues(t, 1, c.ObserveCaptureBuffer(read).RegularDropped)
	// A final loss occurs after the last poll and before this source is retired.
	for first.Snapshot().RegularDropped < 2 {
		first.Send(capture.PacketInfo{Packet: gopacket.NewPacket([]byte{0}, layers.LayerTypeEthernet, gopacket.Default)})
	}
	first.Close()
	active.Store(second)
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			for range 100 {
				c.ObserveCaptureBuffer(read)
			}
		})
	}
	workers.Wait()
	observed := c.ObserveCaptureBuffer(read)
	require.EqualValues(t, 3, observed.RegularDropped)
	require.Equal(t, second.Snapshot().RegularCapacity, observed.Queue.RegularCapacity)
	require.EqualValues(t, 3, c.ToProto(0).CaptureBufferRegularDrops)
	require.EqualValues(t, 3, c.ToProto(0).PacketsDropped)
	require.False(t, c.ToProto(0).GetCountersSaturated())
	active.Store(nil)
	require.EqualValues(t, 3, c.ObserveCaptureBuffer(read).RegularDropped)
}

func TestCaptureLossOverflowIncludesOnlyRefusedLanesAndExplicitLosses(t *testing.T) {
	c := New()
	c.IncrementCaptureLoss(math.MaxUint64 - 5)
	c.captureMu.Lock()
	c.observeBufferLocked(capture.BufferObservation{RegularDropped: 2, SIPDropped: 3, SIPDemoted: 4, RetiredPacketProducts: 6})
	c.captureMu.Unlock()
	snapshot := c.CounterSnapshot()
	require.Equal(t, uint64(math.MaxUint64), snapshot.CaptureLoss)
	require.False(t, snapshot.Saturated, "reaching the exact maximum is representable")
	require.EqualValues(t, 5, snapshot.Dropped)
	c.IncrementCaptureLoss(1)
	report := c.ToProto(0)
	require.Equal(t, uint64(math.MaxUint64), report.CaptureLosses)
	require.True(t, report.GetCountersSaturated())
	require.EqualValues(t, 4, report.CaptureBufferSipDemotions)
	require.EqualValues(t, 6, report.GetCaptureQueueRetiredPacketProducts())
}

func TestCollectorSnapshotBarrierPreservesCausalCapturedMatchedCounts(t *testing.T) {
	c := New()
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			for range 1000 {
				c.IncrementCaptured()
				c.IncrementMatched()
			}
		})
	}
	for range 1000 {
		s := c.ToProto(0)
		require.LessOrEqual(t, s.PacketsMatched, s.PacketsCaptured)
	}
	workers.Wait()
	require.EqualValues(t, 16000, c.ToProto(0).PacketsCaptured)
	require.EqualValues(t, 16000, c.ToProto(0).PacketsMatched)
}
