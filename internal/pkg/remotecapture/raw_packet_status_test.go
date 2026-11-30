package remotecapture

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRawCustodyConversionOwnsAvailabilityAndFaultSnapshot(t *testing.T) {
	client := &Client{addr: "processor"}
	for _, raw := range []*management.RawPacketStatus{nil, {}, {SpoolStateReported: proto.Bool(false), OldestAgeState: "unavailable"}, {SpoolStateReported: proto.Bool(true), OldestAgeState: "known", QueuedRecords: 1, DurabilityUncertain: true, SpoolLosses: &management.RawPacketSpoolLossCounters{Version: 1, CounterEpoch: "sender-store", UnmeasuredRecords: 3, PurgedPacketProducts: 7}, Delivery: &management.RawPacketDeliveryCounters{Epoch: "epoch", AcknowledgedPacketProducts: 7}}} {
		want := proto.CloneOf(raw)
		if raw != nil {
			raw.Receiver = &management.RawPacketReceiverCounters{Version: 1, CounterEpoch: "foreign"}
		}
		wire := &management.ConnectedHunter{Stats: &management.HunterStats{RawPackets: raw}}
		got := client.convertToHunterInfo(wire)
		require.True(t, proto.Equal(want, got.RawPackets))
		list := types.CloneHunterTelemetrySnapshots([]types.HunterInfo{got})
		if raw == nil {
			require.Nil(t, got.RawPackets)
			require.Nil(t, list[0].RawPackets)
			continue
		}
		require.NotSame(t, raw, got.RawPackets)
		require.NotSame(t, got.RawPackets, list[0].RawPackets)
		raw.OldestAgeState = "mutated wire"
		got.RawPackets.Closed = !got.RawPackets.Closed
		if raw.SpoolLosses != nil {
			raw.SpoolLosses.CounterEpoch = "replaced"
			got.RawPackets.SpoolLosses.PurgedPacketProducts++
		}
		if raw.Delivery != nil {
			raw.Delivery.Epoch = "mutated wire epoch"
			got.RawPackets.Delivery.AcknowledgedPacketProducts++
		}
		if got.RawPackets.SpoolStateReported != nil {
			*got.RawPackets.SpoolStateReported = !*got.RawPackets.SpoolStateReported
		}
		require.True(t, proto.Equal(want, list[0].RawPackets), "each consumer owns presence and future additive fields")
	}
	require.Nil(t, client.convertToHunterInfo(&management.ConnectedHunter{}).RawPackets)
}
