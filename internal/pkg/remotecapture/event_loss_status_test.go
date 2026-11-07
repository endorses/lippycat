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
