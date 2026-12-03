package source

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestApplicationFilterRejectionAtFinalTapVerdict(t *testing.T) {
	s := payloadSource(t, 1<<20)
	filter := &sourcePolicyFilter{direct: true}
	s.SetApplicationFilter(filter)
	info := buildUDPPacket(t, 9999, "payload")
	s.SetPacketDemand(func() bool { return false })
	s.processCapturedPacket(info, nil)
	require.Nil(t, s.Stats().ApplicationFilterRejectedPacketProducts)
	s.SetPacketDemand(func() bool { return true })
	s.processCapturedPacket(info, nil)
	batch := <-s.Batches()
	defer batch.RunAfterProcess()
	require.Equal(t, proto.Uint64(0), batch.Stats.ApplicationFilterRejectedPacketProducts)
	filter.direct = false
	s.processCapturedPacket(info, nil)
	require.Empty(t, s.batches)
	require.Equal(t, proto.Uint64(1), s.localBatchStats().ApplicationFilterRejectedPacketProducts)
	require.Zero(t, s.Stats().PacketsDropped)
	require.Equal(t, batch.Stats.CounterEpoch, s.Stats().CounterEpoch)
	s.stats.applicationFilterRejected.Store(math.MaxUint64 - 1)
	s.processCapturedPacket(info, nil)
	last := s.localBatchStats()
	require.Equal(t, proto.Uint64(math.MaxUint64), last.ApplicationFilterRejectedPacketProducts)
	require.False(t, last.GetCountersSaturated())
	s.processCapturedPacket(info, nil)
	require.True(t, s.localBatchStats().GetCountersSaturated())
	require.False(t, last.GetCountersSaturated())
}
