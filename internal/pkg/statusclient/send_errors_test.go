package statusclient

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestSendErrorJSONAvailabilityAndDetachedSourceSnapshot(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		source := &management.ConnectedHunter{Stats: &management.HunterStats{SendErrorPacketProducts: count, PacketsDropped: 7, TransportLosses: 3, CounterEpoch: "source", CountersSaturated: proto.Bool(false)}}
		snapshot := hunterToJSON(source)
		for _, pretty := range []bool{false, true} {
			body, err := HunterToJSON(source, pretty)
			require.NoError(t, err)
			var got struct {
				Stats map[string]json.RawMessage `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(body, &got))
			require.Equal(t, count != nil, got.Stats["send_error_packet_products"] != nil)
			if count != nil {
				var value uint64
				require.NoError(t, json.Unmarshal(got.Stats["send_error_packet_products"], &value))
				require.Equal(t, *count, value)
			}
			require.JSONEq(t, "7", string(got.Stats["packets_dropped"]))
			require.JSONEq(t, "3", string(got.Stats["transport_losses"]))
			require.JSONEq(t, `"source"`, string(got.Stats["counter_epoch"]))
		}
		if count != nil {
			old := *count
			*count = 19
			require.Equal(t, old, *snapshot.Stats.SendErrorPacketProducts)
			*snapshot.Stats.SendErrorPacketProducts = 23
			require.EqualValues(t, 19, *source.Stats.SendErrorPacketProducts)
		}
		*source.Stats.CountersSaturated = true
		require.False(t, *snapshot.Stats.CountersSaturated)
	}
	require.Nil(t, hunterToJSON(&management.ConnectedHunter{}).Stats)
}
