package source

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestLocalPacedReplayCancellationKeepsAcceptedPassAndConsumerOwnership(t *testing.T) {
	base := time.Unix(100, 123).UTC()
	s := NewLocalSource(LocalSourceConfig{
		OfflineFiles:           []string{finiteLocalFile(t, false, base, base.Add(time.Hour))},
		OfflinePasses:          sourceRepeatCount(2),
		OfflinePace:            true,
		BatchSize:              1,
		BatchBuffer:            1,
		BufferSize:             1,
		ForwardingPayloadBytes: 4096,
	})
	require.NoError(t, s.EnableReplayPassBoundaries())
	var rearmed atomic.Bool
	require.NoError(t, s.SetReplayPassRearm(func(context.Context, uint32) error {
		rearmed.Store(true)
		return nil
	}))
	cancel, done := finiteLocalStart(t, s)
	first := nextRepeatBatch(t, s)
	defer first.ReleaseForwardingPayloads()
	require.Len(t, first.Envelopes, 1)
	packet := first.Envelopes[0]
	require.Equal(t, pipeline.SourcePCAPReplay, packet.Source.Kind)
	require.True(t, first.HistoricalReplay)
	require.Equal(t, base, packet.CaptureTime)
	require.Equal(t, base, packet.Source.ObservationTime)
	require.Equal(t, []byte{0}, finiteLocalMarkers(t, []*PacketBatch{first}))
	epoch := first.CaptureEpoch
	require.NotEmpty(t, epoch)
	require.Equal(t, epoch, packet.Source.ObservationScope.CaptureEpoch())
	require.EqualValues(t, 1, first.ReplayPass)

	// The reader owns the next physical record before its pacing wait. The
	// hour-long capture gap leaves it outside processing and pass settlement.
	require.Eventually(t, func() bool { return s.Stats().PacketsCaptured == 2 }, 5*time.Second, time.Millisecond)
	require.Never(t, func() bool { return s.Stats().PacketsForwarded > 1 }, 20*time.Millisecond, time.Millisecond)
	require.Equal(t, base, s.ObservationClock().Now())
	require.Positive(t, s.ForwardingPayloadSnapshot().Bytes)

	cancel()
	require.ErrorIs(t, finiteLocalResult(t, done), context.Canceled)
	require.Empty(t, finiteLocalCollect(t, s))
	require.False(t, rearmed.Load())
	require.Equal(t, epoch, s.CurrentCaptureEpoch())
	require.Equal(t, epoch, s.FirstCaptureEpoch())
	require.EqualValues(t, 1, s.CurrentReplayPass())
	at, known := s.FinalObservation()
	require.True(t, known)
	require.Equal(t, base, at)
	stats := s.Stats()
	require.EqualValues(t, 2, stats.PacketsCaptured)
	require.EqualValues(t, 1, stats.PacketsForwarded)
	require.Zero(t, stats.PacketsDropped)
	require.Positive(t, s.ForwardingPayloadSnapshot().Bytes, "already dequeued work remains consumer-owned")
	first.RunAfterProcess()
	first.ReleaseForwardingPayloads()
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}
