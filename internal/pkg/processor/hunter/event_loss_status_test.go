package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestEventLossStatusOwnsLatestReportAndRegistrationLifetime(t *testing.T) {
	m := NewManager("central", 1, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	snapshot := func() *management.EventLossStatus { return m.GetAll("edge")[0].EventLossStatus }
	require.Nil(t, snapshot())
	for _, value := range []*management.EventLossStatus{nil, {}, {Version: 1, CollectorEpoch: "collector", Dispatcher: &management.EventDispatchRefusalStatus{CounterEpoch: "dispatcher", UnassignedRefusals: 3}, Producer: &management.EventLossProducerStatus{ProducerSessionId: "producer", LocalPending: []*management.EventLossKindStatus{{Kind: management.EventLossObservationKind_EVENT_LOSS_OBSERVATION_KIND_TRANSPORT, CountOnly: 2}}, Spool: &management.EventLossSpoolStatus{Available: true, Durable: true, PendingMetadataUnits: 1}}}} {
		m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_STOPPING, &management.HunterStats{EventLossStatus: value})
		require.True(t, proto.Equal(value, snapshot()))
		if value != nil {
			want := proto.Clone(value)
			value.CollectorEpoch = "mutated input"
			got := snapshot()
			got.CollectorEpoch = "mutated output"
			if got.Producer != nil {
				got.Producer.LocalPending[0].CountOnly = 999
				value.Producer.Spool.Available = false
			}
			require.True(t, proto.Equal(want, snapshot()), "received and returned metadata must not alias manager storage")
		}
	}
	prior := snapshot()
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_ERROR, nil)
	require.True(t, proto.Equal(prior, snapshot()), "health-only reports preserve last observed metadata")
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	require.Nil(t, snapshot(), "stats-bearing legacy reports clear availability")
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_STOPPING, &management.HunterStats{EventLossStatus: prior})
	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	require.Nil(t, snapshot(), "registration starts a new observation lifetime")
	require.NotNil(t, prior)
}
