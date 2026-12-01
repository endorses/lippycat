package source

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

type failingObservationDrain struct{ err error }

func (d failingObservationDrain) AssemblePacket(capture.PacketInfo) bool { return false }
func (d failingObservationDrain) DrainCapture(context.Context) error     { return d.err }

type failingLiveObservationOwner struct {
	nativeSourceOwner
	err error
}

func (o *failingLiveObservationOwner) AdvanceObservation() error { return o.err }

func TestNativeDequeuedObservationFailureRetiresInputOnce(t *testing.T) {
	failure := errors.New("unable to finish preceding observation")
	for _, protocol := range []string{"dns", "voip"} {
		t.Run(protocol, func(t *testing.T) {
			s := NewLocalSource(LocalSourceConfig{ProtocolMode: protocol, OfflineFiles: []string{"capture.pcap"}, BatchSize: 1})
			s.ctx, s.cancel = context.WithCancel(t.Context())
			t.Cleanup(s.Stop)
			t.Cleanup(s.radiusProcessor.Close)
			if protocol == "dns" {
				require.NoError(t, s.SetReportingNativePacketProcessor(&nativeSourceOwner{
					advance: func(time.Time) error { return failure },
					process: func(capture.PacketInfo) bool { t.Fatal("failed observation reached selection"); return false },
				}))
			} else {
				s.tcpAssembler = failingObservationDrain{failure}
			}
			b, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{
				RegularCapacity: 1, OutputCapacity: 1, ForwardingPayloadPool: s.forwardingPayloadPool,
			})
			require.NoError(t, err)
			t.Cleanup(b.Close)
			s.replacePacketBuffer(nil, b)
			info := buildTCPPacket(t, 7)
			info.SourcePath = "capture.pcap"
			info.ObservationTime, info.ObservationTimeKnown = time.Unix(42, 0), true
			require.True(t, b.Send(info))
			input := <-b.Receive()
			require.Positive(t, s.ForwardingPayloadSnapshot().Bytes)
			s.processCapturedPacket(input, s.tcpAssembler)
			require.ErrorIs(t, s.ctx.Err(), context.Canceled)
			require.ErrorIs(t, s.offlineError, failure)
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
			require.Zero(t, s.ForwardingPayloadSnapshot().Allocations)
			st := s.Stats()
			require.True(t, st.CaptureQueueRetiredPacketProductsKnown)
			require.EqualValues(t, 1, st.CaptureQueueRetiredPacketProducts)
			batch := s.localBatchStats()
			require.Equal(t, st.CounterEpoch, batch.CounterEpoch)
			require.EqualValues(t, 1, batch.GetCaptureQueueRetiredPacketProducts())
			require.Zero(t, batch.GetSelectedPacketProducts())
			require.Zero(t, batch.GetShutdownDiscardedPacketProducts())
			require.Zero(t, batch.GetNativeAnalysisLostOriginalRecords())
			require.Zero(t, batch.GetDropped())
			require.Zero(t, batch.GetBatchChannelDrops())
			require.Empty(t, s.Batches())
			b.Close()
			s.replacePacketBuffer(b, nil)
			require.EqualValues(t, 1, s.Stats().CaptureQueueRetiredPacketProducts)
		})
	}
}

func TestNativeObservationFailureWithoutInputDoesNotRetirePacket(t *testing.T) {
	failure := errors.New("live observation ended")
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "dns", BatchSize: 1})
	s.ctx, s.cancel = context.WithCancel(t.Context())
	t.Cleanup(s.Stop)
	t.Cleanup(s.radiusProcessor.Close)
	require.NoError(t, s.SetReportingNativePacketProcessor(&failingLiveObservationOwner{err: failure}))
	require.ErrorIs(t, s.advanceNativeObservation(capture.PacketInfo{}), failure)
	require.Zero(t, s.Stats().CaptureQueueRetiredPacketProducts)

	b := capture.NewPacketBuffer(t.Context(), 1)
	t.Cleanup(b.Close)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- b.Drain(ctx) }()
	marker := <-b.Receive()
	require.True(t, marker.IsDrainBarrier())
	s.processCapturedPacket(marker, nil)
	require.ErrorIs(t, s.offlineError, failure)
	require.Zero(t, s.Stats().CaptureQueueRetiredPacketProducts)
	require.Zero(t, s.localBatchStats().GetDropped())
	// A refused marker cannot acknowledge the preceding work.
	cancel()
	require.ErrorIs(t, <-finished, context.Canceled)
}
