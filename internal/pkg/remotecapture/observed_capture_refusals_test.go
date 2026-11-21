package remotecapture

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestObservedCaptureRefusalRemoteOptionalAvailability(t *testing.T) {
	c := &Client{addr: "receiver"}
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		h := &management.ConnectedHunter{Stats: &management.HunterStats{ObservedCaptureBoundaryRefusedAttempts: count, SendErrorPacketProducts: proto.Uint64(3), CounterEpoch: "source", CountersSaturated: proto.Bool(true), PacketsDropped: 7}}
		wire, err := proto.Marshal(h)
		require.NoError(t, err)
		var decoded management.ConnectedHunter
		require.NoError(t, proto.Unmarshal(wire, &decoded))
		got := c.convertToHunterInfo(&decoded)
		require.Equal(t, count != nil, got.ObservedCaptureBoundaryRefusedAttemptsKnown)
		require.Equal(t, h.Stats.GetObservedCaptureBoundaryRefusedAttempts(), got.ObservedCaptureBoundaryRefusedAttempts)
		require.EqualValues(t, 3, got.SendErrorPacketProducts)
		require.True(t, got.SendErrorPacketProductsKnown)
		require.EqualValues(t, 7, got.PacketsDropped)
		require.Equal(t, "source", got.CounterEpoch)
		*decoded.Stats.CountersSaturated = false
		require.True(t, *got.CountersSaturated)
	}
	for _, h := range []*management.ConnectedHunter{{}, {Stats: &management.HunterStats{CounterEpoch: "native"}}} {
		require.False(t, c.convertToHunterInfo(h).ObservedCaptureBoundaryRefusedAttemptsKnown)
	}
}
