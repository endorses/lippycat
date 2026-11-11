package source

import (
	"context"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"sync"
	"testing"
	"time"
)

func TestLocalCaptureQueueRetirementSurvivesReplacementAndBatchProjection(t *testing.T) {
	s := nativeCounterSource(t)
	require.False(t, NewGRPCSource(GRPCSourceConfig{}).Stats().CaptureQueueRetiredPacketProductsKnown)
	makeBuffer := func(count int) *capture.PacketBuffer {
		b, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{RegularCapacity: 8, SIPCapacity: 8, OutputCapacity: 8})
		require.NoError(t, err)
		for range count {
			require.True(t, b.Send(capture.PacketInfo{}))
		}
		b.Close()
		_, err = b.DiscardClosedOutput()
		require.NoError(t, err)
		return b
	}
	first, second := makeBuffer(3), makeBuffer(2)
	s.replacePacketBuffer(nil, first)
	require.EqualValues(t, 3, s.Stats().CaptureQueueRetiredPacketProducts)
	s.replacePacketBuffer(first, second)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 100 {
				require.EqualValues(t, 5, s.Stats().CaptureQueueRetiredPacketProducts)
			}
		})
	}
	workers.Wait()
	s.replacePacketBuffer(second, nil)
	st := s.Stats()
	require.True(t, st.CaptureQueueRetiredPacketProductsKnown)
	require.EqualValues(t, 5, st.CaptureQueueRetiredPacketProducts)
	require.Zero(t, st.PacketsDropped)
	require.Zero(t, st.RetirementDiscards)
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("selected")}, nil, nil, nil)
	batch := <-s.Batches()
	require.NotNil(t, batch.Stats.CaptureQueueRetiredPacketProducts)
	require.EqualValues(t, 5, batch.Stats.GetCaptureQueueRetiredPacketProducts())
	wire, err := batch.ToProtoBatchE()
	require.NoError(t, err)
	require.NotNil(t, wire.Stats.CaptureQueueRetiredPacketProducts)
	require.EqualValues(t, 5, wire.Stats.GetCaptureQueueRetiredPacketProducts())
	require.Zero(t, wire.Stats.Dropped)
}

func TestLocalCaptureWorkerCancellationRetiresDispatcherAndQueuedTailsExactlyOnce(t *testing.T) {
	s := nativeCounterSource(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.ctx, s.cancel = ctx, cancel
	blocker := &blockingTCPAssembler{entered: make(chan struct{}), release: make(chan struct{})}
	defer blocker.Release()
	s.SetTCPAssembler(blocker)
	const count = detectionWorkerChanBuffer + 4
	pb, err := capture.NewPacketBufferWithConfig(ctx, capture.PacketBufferConfig{RegularCapacity: count, SIPCapacity: count, OutputCapacity: count, ForwardingPayloadPool: s.forwardingPayloadPool})
	require.NoError(t, err)
	defer pb.Close()
	s.replacePacketBuffer(nil, pb)
	for i := range count {
		require.NoError(t, pb.SendBlockingContext(ctx, buildTCPPacket(t, uint32(1000+i))))
	}
	require.Eventually(t, func() bool { return pb.Snapshot().OutputLength == count }, time.Second, time.Millisecond)
	done := make(chan struct{})
	s.wg.Add(1)
	go func() { s.batchingLoopWithWorkers(2); close(done) }()
	select {
	case <-blocker.entered:
	case <-time.After(time.Second):
		t.Fatal("worker did not enter protocol processing")
	}
	// One record is processing, 4096 await that worker, one is held by the
	// dispatcher at its full channel, and two remain in the capture output.
	require.Eventually(t, func() bool { return pb.Snapshot().OutputLength == 2 }, time.Second, time.Millisecond)
	cancel()
	blocker.Release()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("canceled worker dispatcher did not join")
	}
	require.EqualValues(t, detectionWorkerChanBuffer+1, s.Stats().CaptureQueueRetiredPacketProducts)
	pb.Close()
	_, err = pb.DiscardClosedOutput()
	require.NoError(t, err)
	st := s.Stats()
	require.EqualValues(t, count-1, st.CaptureQueueRetiredPacketProducts, "only the first product reached protocol processing")
	require.Zero(t, st.PacketsDropped)
	require.Zero(t, st.RetirementDiscards)
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	_, err = pb.DiscardClosedOutput()
	require.NoError(t, err)
	s.replacePacketBuffer(pb, nil)
	require.EqualValues(t, count-1, s.Stats().CaptureQueueRetiredPacketProducts, "cleanup and replacement cannot recount abandoned work")
}
