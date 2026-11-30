package statusclient

import (
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestSenderSpoolLossJSONPreservesMeasuredZeroUnitsAndAvailability(t *testing.T) {
	for _, tc := range []struct {
		name     string
		owner    *bool
		losses   *management.RawPacketSpoolLossCounters
		measured bool
	}{
		{"legacy", nil, nil, false},
		{"future version", nil, &management.RawPacketSpoolLossCounters{Version: 2, CounterEpoch: "future"}, false},
		{"missing epoch", nil, &management.RawPacketSpoolLossCounters{Version: 1, ExpiredPacketProducts: 91}, false},
		{"no spool owner", proto.Bool(false), &management.RawPacketSpoolLossCounters{Version: 1, CounterEpoch: "stale"}, false},
		{"measured zero", proto.Bool(true), &management.RawPacketSpoolLossCounters{Version: 1, CounterEpoch: "sender"}, true},
		{"measured", proto.Bool(true), &management.RawPacketSpoolLossCounters{Version: 1, CounterEpoch: "sender", UnmeasuredRecords: 3, OversizedPacketProducts: 4, ExhaustedPacketProducts: 7, ExpiredPacketProducts: 10, PurgedPacketProducts: ^uint64(0), PurgedSaturated: true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := &management.RawPacketStatus{SpoolStateReported: tc.owner, Dropped: 21, SpoolLosses: tc.losses}
			wire, err := HunterToJSON(&management.ConnectedHunter{Stats: &management.HunterStats{RawPackets: raw}}, false)
			require.NoError(t, err)
			var output struct {
				Stats struct {
					Raw map[string]json.RawMessage `json:"raw_packets"`
				} `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(wire, &output))
			require.Equal(t, "21", string(output.Stats.Raw["dropped"]))
			value, present := output.Stats.Raw["spool_losses"]
			require.Equal(t, tc.measured, present)
			if present {
				var fields map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(value, &fields))
				require.Len(t, fields, tc.losses.ProtoReflect().Descriptor().Fields().Len(), "zero counts and saturation flags must be explicit")
				var decoded management.RawPacketSpoolLossCounters
				require.NoError(t, json.Unmarshal(value, &decoded))
				require.True(t, proto.Equal(tc.losses, &decoded))
			}
		})
	}
}
