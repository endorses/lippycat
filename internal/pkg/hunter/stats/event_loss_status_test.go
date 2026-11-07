//go:build hunter || all

package stats

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestEventLossProviderPreservesAvailabilityScopeAndOwnership(t *testing.T) {
	c := New()
	require.Nil(t, c.ToProto(0).EventLossStatus)
	owner := &management.EventLossStatus{Version: 1, SourceNodeId: "node", Dispatcher: &management.EventDispatchRefusalStatus{CounterEpoch: "dispatcher", UnassignedRefusals: 4}, Producer: &management.EventLossProducerStatus{LocalPending: []*management.EventLossKindStatus{{Kind: management.EventLossObservationKind_EVENT_LOSS_OBSERVATION_KIND_TRANSPORT, CountOnly: 2}}}}
	c.SetEventLossProvider(func() *management.EventLossStatus { return owner })
	report := c.ToProto(0)
	require.Equal(t, report.CounterEpoch, report.EventLossStatus.CollectorEpoch)
	require.Equal(t, "dispatcher", report.EventLossStatus.Dispatcher.CounterEpoch)
	report.EventLossStatus.Producer.LocalPending[0].CountOnly = 99
	require.EqualValues(t, 2, owner.Producer.LocalPending[0].CountOnly)
	require.Empty(t, owner.CollectorEpoch)
	owner.Dispatcher = nil
	require.Nil(t, c.ToProto(0).EventLossStatus.Dispatcher)
	c.SetEventLossProvider(nil)
	require.Nil(t, c.ToProto(0).EventLossStatus)
}
