package capture

import (
	"context"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPacketBufferRetirementAccountsOwnedLanesMergerAndOutputExactlyOnce(t *testing.T) {
	regular, sip, n := sameSizePayloadPackets()
	pb, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 8, SIPCapacity: 8, OutputCapacity: 1, InputPayloadBytes: 16 * n})
	require.NoError(t, err)
	t.Cleanup(pb.Close)
	require.True(t, pb.Send(regular))
	require.Eventually(t, func() bool { return len(pb.mergedCh) == 1 }, time.Second, time.Millisecond)
	require.True(t, pb.Send(regular))
	require.Eventually(t, func() bool { return len(pb.ch) == 0 && pb.Snapshot().InputPayloadBytes == n }, time.Second, time.Millisecond)
	// The blocked merger cannot consume either lane until output has space.
	require.True(t, pb.Send(regular))
	require.True(t, pb.Send(sip))
	require.Len(t, pb.ch, 1)
	require.Len(t, pb.sipCh, 1)
	pb.Close()
	require.EqualValues(t, 3, pb.Snapshot().RetiredPacketProducts)
	require.Zero(t, pb.Snapshot().InputPayloadBytes)
	count, err := pb.DiscardClosedOutput()
	require.NoError(t, err)
	require.EqualValues(t, 1, count)
	require.EqualValues(t, 4, pb.Snapshot().RetiredPacketProducts)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() { pb.Close(); _, err := pb.DiscardClosedOutput(); require.NoError(t, err) })
	}
	workers.Wait()
	require.EqualValues(t, 4, pb.Snapshot().RetiredPacketProducts)
	require.Zero(t, pb.GetDropped())
	require.Zero(t, pb.GetSIPDropped())
}

func TestPacketBufferRetirementExcludesMarkersDemotionAndPreownershipCancellation(t *testing.T) {
	regular, sip, _ := sameSizePayloadPackets()
	pb := manualPayloadBuffer(t, 2, 1, 0)
	require.True(t, pb.Send(sip))
	require.True(t, pb.Send(sip)) // successful demotion owns another product, not a loss yet
	require.EqualValues(t, 1, pb.Snapshot().SIPDemoted)
	require.Zero(t, pb.Snapshot().RetiredPacketProducts)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, pb.SendBlockingContext(ctx, regular), context.Canceled)
	pb.cancel()
	pb.releaseAbandonedInputPayloads()
	require.EqualValues(t, 2, pb.Snapshot().RetiredPacketProducts)
	pb.mergedCh <- PacketInfo{drainBarrier: &packetDrainBarrier{consumed: make(chan struct{})}}
	close(pb.mergedCh)
	count, err := pb.DiscardClosedOutput()
	require.NoError(t, err)
	require.Zero(t, count)
	require.EqualValues(t, 2, pb.Snapshot().RetiredPacketProducts)
}

func TestPacketBufferRetirementSaturates(t *testing.T) {
	pb := manualPayloadBuffer(t, 1, 1, 0)
	pb.retired = math.MaxInt64 - 1
	pb.retirePacket(PacketInfo{})
	pb.retirePacket(PacketInfo{})
	require.EqualValues(t, math.MaxInt64, pb.Snapshot().RetiredPacketProducts)
	require.True(t, pb.Snapshot().CountersSaturated)
}
