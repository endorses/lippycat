package remotecapture

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRawDestinationRefusalAndBestEffortHandoffRemoteOptionalAvailability(t *testing.T) {
	c := &Client{addr: "receiver"}
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		h := &management.ConnectedHunter{Stats: &management.HunterStats{BestEffortHandedOffPacketProducts: count, SendErrorPacketProducts: proto.Uint64(3), CounterEpoch: "source", CountersSaturated: proto.Bool(true), PacketsDropped: 7}}
		h.Stats.RawDestinationRefusedPacketProducts = count
		h.Stats.CaptureQueueDestinationRefusedPacketProducts = count
		h.Stats.CaptureQueueShutdownRefusedPacketProducts = count
		h.Stats.BestEffortNoStreamPacketProducts = count
		h.Stats.BestEffortEncodingErrorPacketProducts = count
		h.Stats.SelectedPacketProducts = count
		wire, err := proto.Marshal(h)
		require.NoError(t, err)
		var decoded management.ConnectedHunter
		require.NoError(t, proto.Unmarshal(wire, &decoded))
		got := c.convertToHunterInfo(&decoded)
		require.Equal(t, count != nil, got.BestEffortHandedOffPacketProductsKnown)
		require.Equal(t, h.Stats.GetBestEffortHandedOffPacketProducts(), got.BestEffortHandedOffPacketProducts)
		require.Equal(t, count != nil, got.RawDestinationRefusedPacketProductsKnown)
		require.Equal(t, count != nil, got.CaptureQueueDestinationRefusedPacketProductsKnown)
		require.Equal(t, count != nil, got.CaptureQueueShutdownRefusedPacketProductsKnown)
		require.Equal(t, count != nil, got.BestEffortNoStreamPacketProductsKnown)
		require.Equal(t, count != nil, got.BestEffortEncodingErrorPacketProductsKnown)
		require.Equal(t, h.Stats.GetRawDestinationRefusedPacketProducts(), got.RawDestinationRefusedPacketProducts)
		require.Equal(t, h.Stats.GetCaptureQueueDestinationRefusedPacketProducts(), got.CaptureQueueDestinationRefusedPacketProducts)
		require.Equal(t, h.Stats.GetCaptureQueueShutdownRefusedPacketProducts(), got.CaptureQueueShutdownRefusedPacketProducts)
		require.Equal(t, h.Stats.GetBestEffortNoStreamPacketProducts(), got.BestEffortNoStreamPacketProducts)
		require.Equal(t, h.Stats.GetBestEffortEncodingErrorPacketProducts(), got.BestEffortEncodingErrorPacketProducts)
		require.Equal(t, count != nil, got.SelectedPacketProductsKnown)
		require.Equal(t, h.Stats.GetSelectedPacketProducts(), got.SelectedPacketProducts)
		require.EqualValues(t, 3, got.SendErrorPacketProducts)
		require.True(t, got.SendErrorPacketProductsKnown)
		require.EqualValues(t, 7, got.PacketsDropped)
		require.Equal(t, "source", got.CounterEpoch)
		*decoded.Stats.CountersSaturated = false
		require.True(t, *got.CountersSaturated)
	}
	for _, h := range []*management.ConnectedHunter{{}, {Stats: &management.HunterStats{CounterEpoch: "native"}}} {
		require.False(t, c.convertToHunterInfo(h).BestEffortHandedOffPacketProductsKnown)
		require.False(t, c.convertToHunterInfo(h).RawDestinationRefusedPacketProductsKnown)
		require.False(t, c.convertToHunterInfo(h).CaptureQueueDestinationRefusedPacketProductsKnown)
		require.False(t, c.convertToHunterInfo(h).CaptureQueueShutdownRefusedPacketProductsKnown)
		require.False(t, c.convertToHunterInfo(h).BestEffortNoStreamPacketProductsKnown)
		require.False(t, c.convertToHunterInfo(h).BestEffortEncodingErrorPacketProductsKnown)
		require.False(t, c.convertToHunterInfo(h).SelectedPacketProductsKnown)
	}
}
