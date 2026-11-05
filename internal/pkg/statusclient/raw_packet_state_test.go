package statusclient

import (
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestRawPacketRetainedStateWireAndJSONAvailability(t *testing.T) {
	for _, tc := range []struct {
		name     string
		reported *bool
		age      string
	}{
		{"legacy", nil, ""},
		{"no_owner", proto.Bool(false), "unavailable"},
		{"empty", proto.Bool(true), "empty"},
		{"known", proto.Bool(true), "known"},
		{"restored", proto.Bool(true), "restored_unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := &management.RawPacketStatus{SpoolStateReported: tc.reported, OldestAgeState: tc.age}
			if tc.age == "known" {
				status.OldestAgeNs = 17
				status.LastSequence = 9
				status.PendingLossRanges = 2
				status.DurabilityUncertain = true
				status.CleanupFault = true
				status.Closed = true
			}
			wire, err := proto.Marshal(status)
			require.NoError(t, err)
			decoded := &management.RawPacketStatus{}
			require.NoError(t, proto.Unmarshal(wire, decoded))
			require.True(t, proto.Equal(status, decoded))
			hunter := &management.ConnectedHunter{HunterId: "edge", Stats: &management.HunterStats{RawPackets: decoded}}
			encoded, err := HunterToJSON(hunter, false)
			require.NoError(t, err)
			var output struct {
				Stats struct {
					Raw map[string]json.RawMessage `json:"raw_packets"`
				} `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(encoded, &output))
			if tc.reported == nil {
				require.NotContains(t, output.Stats.Raw, "spool_state_reported")
			} else {
				var reported bool
				require.Contains(t, output.Stats.Raw, "spool_state_reported")
				require.NoError(t, json.Unmarshal(output.Stats.Raw["spool_state_reported"], &reported))
				require.Equal(t, *tc.reported, reported)
			}
			var roundtrip management.RawPacketStatus
			raw, err := json.Marshal(output.Stats.Raw)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(raw, &roundtrip))
			require.True(t, proto.Equal(status, &roundtrip))
		})
	}
	fields := (&management.RawPacketStatus{}).ProtoReflect().Descriptor().Fields()
	for name, number := range map[string]int{"oldest_age_state": 14, "spool_state_reported": 15, "last_sequence": 16, "pending_loss_ranges": 17, "durability_uncertain": 18, "cleanup_fault": 19, "closed": 20} {
		field := fields.ByName(protoreflect.Name(name))
		require.NotNil(t, field)
		require.EqualValues(t, number, field.Number())
	}
	require.True(t, fields.ByNumber(15).HasPresence())
}
