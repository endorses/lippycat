package remotecapture

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestEventLossConversionOwnsUnknownAndNestedObservations(t *testing.T) {
	c := &Client{addr: "processor"}
	for _, value := range []*management.EventLossStatus{nil, {}, {Version: 1, Producer: &management.EventLossProducerStatus{Terminal: true, LocalPending: []*management.EventLossKindStatus{{CountOnly: 3}}, Spool: &management.EventLossSpoolStatus{Available: true, DurabilityUncertain: true}}}, {Version: 2}} {
		if value != nil {
			value.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 0x01})
		}
		wire := &management.ConnectedHunter{Stats: &management.HunterStats{EventLossStatus: value}}
		got := c.convertToHunterInfo(wire)
		list := types.CloneHunterTelemetrySnapshots([]types.HunterInfo{got})
		require.True(t, proto.Equal(value, got.EventLossStatus))
		require.True(t, proto.Equal(value, list[0].EventLossStatus))
		if value == nil {
			continue
		}
		expected := proto.Clone(value)
		value.Version = 99
		got.EventLossStatus.CollectorEpoch = "mutated"
		got.EventLossStatus.ProtoReflect().SetUnknown(nil)
		if got.EventLossStatus.Producer != nil {
			got.EventLossStatus.Producer.LocalPending[0].CountOnly = 999
			value.Producer.Spool.Available = false
		}
		require.True(t, proto.Equal(expected, list[0].EventLossStatus))
	}
	require.Nil(t, c.convertToHunterInfo(&management.ConnectedHunter{}).EventLossStatus)
}

func TestEventLossDeliveryAndRetentionConversionDetachesNestedFutureBacking(t *testing.T) {
	c := &Client{addr: "processor"}
	value := &management.EventLossStatus{Version: 1, CollectorEpoch: "outer", Producer: &management.EventLossProducerStatus{Delivery: &management.EventDeliveryCounters{Version: 99, CounterEpoch: "future", BatchSendAttempts: ^uint64(0), CountersSaturated: true}, Spool: &management.EventLossSpoolStatus{Available: true, RetentionAvailable: true, RetentionVersion: 99, LogicalRecordBytes: 7, PhysicalRecordBytes: 11, PendingRecords: 2, OldestAgeState: "known", OldestAgeNs: 0}}}
	value.Producer.Delivery.ProtoReflect().SetUnknown([]byte{0xf8, 7, 1})
	value.Producer.Spool.ProtoReflect().SetUnknown([]byte{0xf8, 7, 2})
	expected := proto.Clone(value)
	got := c.convertToHunterInfo(&management.ConnectedHunter{Stats: &management.HunterStats{EventLossStatus: value}})
	copy := types.CloneHunterTelemetrySnapshots([]types.HunterInfo{got})
	value.Producer.Delivery.CounterEpoch = "changed input"
	value.Producer.Spool.LogicalRecordBytes = 999
	got.EventLossStatus.Producer.Delivery.ProtoReflect().GetUnknown()[2] = 3
	got.EventLossStatus.Producer.Spool.ProtoReflect().GetUnknown()[2] = 4
	got.EventLossStatus.Producer.Delivery.CountersSaturated = false
	require.True(t, proto.Equal(expected, copy[0].EventLossStatus))
}
