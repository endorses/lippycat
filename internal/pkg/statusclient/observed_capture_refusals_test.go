package statusclient

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestObservedCaptureRefusalJSONAvailabilityAndDetachment(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		h := &management.ConnectedHunter{Stats: &management.HunterStats{ObservedCaptureBoundaryRefusedAttempts: count, SendErrorPacketProducts: proto.Uint64(3), PacketsDropped: 7, CounterEpoch: "source", CountersSaturated: proto.Bool(true)}}
		snapshot := hunterToJSON(h)
		for _, pretty := range []bool{false, true} {
			body, err := HunterToJSON(h, pretty)
			require.NoError(t, err)
			var result struct {
				Stats map[string]json.RawMessage `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(body, &result))
			require.Equal(t, count != nil, result.Stats["observed_capture_boundary_refused_attempts"] != nil)
			if count != nil {
				var value uint64
				require.NoError(t, json.Unmarshal(result.Stats["observed_capture_boundary_refused_attempts"], &value))
				require.Equal(t, *count, value)
			}
			require.JSONEq(t, "3", string(result.Stats["send_error_packet_products"]))
			require.JSONEq(t, "7", string(result.Stats["packets_dropped"]))
			require.JSONEq(t, `"source"`, string(result.Stats["counter_epoch"]))
			require.JSONEq(t, "true", string(result.Stats["counters_saturated"]))
		}
		if count != nil {
			before := *count
			*count = 11
			require.Equal(t, before, *snapshot.Stats.ObservedCaptureBoundaryRefusedAttempts)
			*snapshot.Stats.ObservedCaptureBoundaryRefusedAttempts = 13
			require.EqualValues(t, 11, *count)
		}
	}
}
