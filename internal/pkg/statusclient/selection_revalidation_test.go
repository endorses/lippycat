package statusclient

import (
	"encoding/json"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestSelectionRevalidationJSONAvailabilityAndDetachedValue(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		source := &management.ConnectedHunter{Stats: &management.HunterStats{SelectionRevalidationRejectedPacketProducts: count, PacketsDropped: 10, BatchChannelDrops: 10, CounterEpoch: "source"}}
		snapshot := hunterToJSON(source)
		raw, err := HunterToJSON(source, false)
		require.NoError(t, err)
		var got struct {
			Stats map[string]json.RawMessage `json:"stats"`
		}
		require.NoError(t, json.Unmarshal(raw, &got))
		require.Equal(t, count != nil, got.Stats["selection_revalidation_rejected_packet_products"] != nil)
		if count != nil {
			var value uint64
			require.NoError(t, json.Unmarshal(got.Stats["selection_revalidation_rejected_packet_products"], &value))
			require.Equal(t, *count, value)
			expected := *count
			*count = 99
			require.Equal(t, expected, *snapshot.Stats.SelectionRevalidationRejectedPacketProducts)
		}
		require.JSONEq(t, "10", string(got.Stats["packets_dropped"]))
		require.JSONEq(t, "10", string(got.Stats["batch_channel_drops"]))
		require.JSONEq(t, `"source"`, string(got.Stats["counter_epoch"]))
	}
}
