//go:build hunter || all

package connection

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/stretchr/testify/require"
)

// This qualifies the ordinary registered heartbeat projection, not Run's
// terminal shutdown publication, covered by the actual source/processor
// lifecycle integration test.
func TestHeartbeatPublishesPendingLossWithoutOrdinaryEventAndResetsUnavailable(t *testing.T) {
	m, stream, _ := startControlledHeartbeat(t, false)
	owner := &management.EventLossStatus{Version: 1, SourceNodeId: "edge", Producer: &management.EventLossProducerStatus{ProducerSessionId: "terminal-session", Terminal: true, BatchSequenceExhausted: true, LocalPending: []*management.EventLossKindStatus{{Kind: management.EventLossObservationKind_EVENT_LOSS_OBSERVATION_KIND_TRANSPORT, CountOnly: 2, ExactEvents: 3, RangeUnits: 1}}}}
	var available atomic.Bool
	available.Store(true)
	m.statsCollector.(*stats.Collector).SetEventLossProvider(func() *management.EventLossStatus {
		if available.Load() {
			return owner
		}
		return nil
	})
	result := publishResult(t, m, context.Background())
	report := receiveHeartbeat(t, stream)
	require.Equal(t, "terminal-session", report.Stats.EventLossStatus.Producer.ProducerSessionId)
	require.EqualValues(t, 2, report.Stats.EventLossStatus.Producer.LocalPending[0].CountOnly)
	require.True(t, report.Stats.EventLossStatus.Producer.Terminal)
	require.Equal(t, report.Stats.CounterEpoch, report.Stats.EventLossStatus.CollectorEpoch)
	acknowledgeHeartbeat(t, stream, report.TimestampNs)
	require.NoError(t, awaitHeartbeatResult(t, result))
	available.Store(false)
	result = publishResult(t, m, context.Background())
	report = receiveHeartbeat(t, stream)
	require.Nil(t, report.Stats.EventLossStatus, "unavailable observations must clear rather than reuse terminal metadata")
	acknowledgeHeartbeat(t, stream, report.TimestampNs)
	require.NoError(t, awaitHeartbeatResult(t, result))
}
