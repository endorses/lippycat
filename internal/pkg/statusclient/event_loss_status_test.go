package statusclient

import (
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestHunterJSONPreservesEventLossPresenceAndOwnsNestedObservations(t *testing.T) {
	for _, status := range []*management.EventLossStatus{nil, {Version: 1, CollectorEpoch: "c"}, {Version: 2, Producer: &management.EventLossProducerStatus{Terminal: true, LocalPending: []*management.EventLossKindStatus{{CountOnly: 7}}, Spool: &management.EventLossSpoolStatus{Available: true, Pending: []*management.EventLossKindStatus{{ExactEvents: 8}}}}}} {
		wire := &management.ConnectedHunter{Stats: &management.HunterStats{EventLossStatus: status}}
		converted := hunterToJSON(wire)
		require.True(t, proto.Equal(status, converted.Stats.EventLossStatus))
		if status != nil {
			require.NotSame(t, status, converted.Stats.EventLossStatus)
		}
		encoded, err := HunterToJSON(wire, false)
		require.NoError(t, err)
		var result struct {
			Stats map[string]json.RawMessage `json:"stats"`
		}
		require.NoError(t, json.Unmarshal(encoded, &result))
		if status == nil {
			require.NotContains(t, result.Stats, "event_loss_status")
			continue
		}
		var decoded management.EventLossStatus
		require.NoError(t, json.Unmarshal(result.Stats["event_loss_status"], &decoded))
		require.True(t, proto.Equal(status, &decoded))
		if status.Producer != nil {
			status.Producer.LocalPending[0].CountOnly = 999
			status.Producer.Spool.Pending[0].ExactEvents = 999
			require.EqualValues(t, 7, converted.Stats.EventLossStatus.Producer.LocalPending[0].CountOnly)
			require.EqualValues(t, 8, converted.Stats.EventLossStatus.Producer.Spool.Pending[0].ExactEvents)
		}
	}
}
