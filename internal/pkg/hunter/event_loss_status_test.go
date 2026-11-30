//go:build hunter || all

package hunter

import (
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestEventLossHeartbeatSnapshotRetainsTerminalLocalAndSpoolPopulations(t *testing.T) {
	for _, reliable := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory_ingress", true: "reliable_ingress"}[reliable], func(t *testing.T) {
			directory := t.TempDir()
			elapsed := time.Now()
			spool, err := eventspool.Open(eventspool.Config{Directory: directory, ElapsedClock: func() time.Time { return elapsed }})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			profile := eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY
			if reliable {
				profile = eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE
			}
			client, err := eventforwarding.New(eventforwarding.Config{SourceNodeID: "node", ProducerSessionID: "session", Profile: profile}, spool)
			require.NoError(t, err)
			sink, err := eventforwarding.NewSink(client, ^uint64(0), 1)
			require.NoError(t, err)
			loss := func(count, first, last uint64) *eventsv1.EventLoss {
				out := &eventsv1.EventLoss{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: count, SourceNodeId: "node", ProducerSessionId: "session"}
				if first != 0 {
					out.EventSequenceRanges = []*eventsv1.SequenceRange{{First: first, Last: last}}
				}
				return out
			}
			sink.HandleDroppedLosses(loss(3, 1, 2))
			require.NoError(t, sink.Flush(t.Context())) // Final carrier; no ordinary event.
			sink.HandleDroppedLosses(loss(4, 3, 4))
			require.Error(t, sink.Flush(t.Context())) // Cannot allocate another carrier.
			_, err = spool.RetainLosses([]*eventsv1.EventLoss{loss(2, 5, 5)})
			require.NoError(t, err)
			dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 1})
			require.NoError(t, err)
			// Refused pre-start unassigned input has no manufactured exact proof.
			require.False(t, dispatcher.Enqueue(events.NewDNSEvent(events.Envelope{})))
			collector := stats.New()
			h := &Hunter{config: Config{HunterID: "node", EventSpoolDir: directory}, statsCollector: collector, eventDispatcher: dispatcher, eventForwarder: client, eventSpool: spool}
			collector.SetEventLossProvider(h.eventLossStatus)
			before := client.LossMetadataSnapshot()
			metrics := spool.SnapshotMetrics()
			first := collector.ToProto(0)
			require.EqualValues(t, 1, first.EventLossStatus.Version)
			require.Equal(t, first.CounterEpoch, first.EventLossStatus.CollectorEpoch)
			require.NotEmpty(t, first.EventLossStatus.Dispatcher.CounterEpoch)
			require.EqualValues(t, 1, first.EventLossStatus.Dispatcher.UnassignedRefusals)
			producer := first.EventLossStatus.Producer
			require.EqualValues(t, 1, producer.GetDelivery().GetVersion())
			require.NotEmpty(t, producer.GetDelivery().GetCounterEpoch())
			require.Zero(t, producer.Delivery.BatchSendAttempts)
			require.False(t, producer.Delivery.CountersSaturated)
			require.EqualValues(t, 1, producer.Spool.RetentionVersion)
			require.True(t, producer.Spool.RetentionAvailable)
			require.Equal(t, spool.Status().LogicalBytes, producer.Spool.LogicalRecordBytes)
			require.Equal(t, spool.Status().PhysicalBytes, producer.Spool.PhysicalRecordBytes)
			require.EqualValues(t, spool.Status().PendingRecords, producer.Spool.PendingRecords)
			require.Equal(t, "known", producer.Spool.OldestAgeState)
			require.Zero(t, producer.Spool.OldestAgeNs, "a known elapsed age of zero is distinct from unavailable")
			require.True(t, producer.Terminal)
			require.True(t, producer.BatchSequenceExhausted)
			require.Equal(t, "session", producer.ProducerSessionId)
			require.EqualValues(t, 2, producer.LocalPending[0].CountOnly)
			require.EqualValues(t, 2, producer.LocalPending[0].ExactEvents)
			require.True(t, producer.Spool.Durable, "sender storage is persistent independently of receiver ingress profile")
			require.True(t, producer.Spool.Available)
			require.EqualValues(t, 1, producer.Spool.Pending[0].CountOnly)
			require.EqualValues(t, 1, producer.Spool.Pending[0].ExactEvents)
			require.EqualValues(t, 1, producer.Spool.Retained[0].CountOnly)
			require.EqualValues(t, 2, producer.Spool.Retained[0].ExactEvents)
			require.Positive(t, producer.Spool.PendingMetadataUnitLimit)
			require.Positive(t, producer.Spool.PendingMetadataByteLimit)
			wire, err := proto.Marshal(&management.HunterHeartbeat{Stats: first})
			require.NoError(t, err)
			decoded := new(management.HunterHeartbeat)
			require.NoError(t, proto.Unmarshal(wire, decoded))
			require.True(t, proto.Equal(first, decoded.Stats))
			for range 5 {
				require.True(t, proto.Equal(first.EventLossStatus, collector.ToProto(0).EventLossStatus))
			}
			require.Equal(t, before, client.LossMetadataSnapshot())
			require.Equal(t, metrics, spool.SnapshotMetrics())
			sink.HandleDroppedLosses(loss(^uint64(0), 0, 0))
			saturated := collector.ToProto(0).EventLossStatus.Producer
			require.True(t, saturated.CountOnlyOverflow)
			require.True(t, saturated.Saturated)
			require.True(t, saturated.LocalPending[0].Saturated)
			require.NoError(t, spool.Close())
			require.True(t, collector.ToProto(0).EventLossStatus.Producer.Spool.Closed)
			replacement, err := events.NewDispatcher(events.Config{QueueSize: 1})
			require.NoError(t, err)
			h.eventMu.Lock()
			h.eventDispatcher = replacement
			h.eventMu.Unlock()
			after := collector.ToProto(0)
			require.Equal(t, first.CounterEpoch, after.CounterEpoch)
			require.NotEqual(t, first.EventLossStatus.Dispatcher.CounterEpoch, after.EventLossStatus.Dispatcher.CounterEpoch)
			require.Zero(t, after.EventLossStatus.Dispatcher.UnassignedRefusals)
			h.eventMu.Lock()
			h.eventDispatcher = nil
			h.eventForwarder = nil
			h.eventMu.Unlock()
			empty := collector.ToProto(0).EventLossStatus
			require.EqualValues(t, 1, empty.Version)
			require.Nil(t, empty.Dispatcher)
			require.Nil(t, empty.Producer)
		})
	}
}

func TestEventLossStatusUnknownKindsAreUnavailableInsteadOfSilentlyEmpty(t *testing.T) {
	require.False(t, validLossStatusKinds([]eventspool.LossKindSnapshot{{Kind: 99, CountOnly: 3}}))
	require.False(t, validLossStatusKinds([]eventspool.LossKindSnapshot{{Kind: 1}, {Kind: 1}}))
}

func TestEventAnalysisAndForwardingLossesReachDistinctHeartbeatCounters(t *testing.T) {
	h, _ := eventCaptureAdmissionHunter(t)
	h.eventRuntime.Close()
	info := eventEpochInfo(t, h, h.captureManager.ActiveCaptureEpoch(), h.config.HunterID, "GET / HTTP/1.1\r\n\r\n", 100)
	h.analyzeEventPacket(info)

	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	producer, err := events.NewLiveProducer(h.config.HunterID)
	require.NoError(t, err)
	h.eventForwarder, err = h.newEventForwarder(spool, producer.SessionID())
	require.NoError(t, err)
	h.statsCollector.SetEventLossProvider(h.eventLossStatus)
	sink, err := eventforwarding.NewSink(h.eventForwarder, 1, 1)
	require.NoError(t, err)
	require.NoError(t, sink.SetAcceptedKinds([]eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_DNS}))
	// Negotiation excludes NTP; DNS is supported but Go zero fails encoding.
	require.NoError(t, sink.HandleEvent(t.Context(), producer.Assign(events.NewNTPEvent(events.Envelope{Timestamp: time.Unix(1, 0)}))))
	require.NoError(t, sink.HandleEvent(t.Context(), producer.Assign(events.NewDNSEvent(events.Envelope{}))))

	heartbeat := h.statsCollector.ToProto(0)
	require.EqualValues(t, 1, heartbeat.GetAnalysisLosses())
	require.EqualValues(t, 1, heartbeat.GetUnsupportedKindLosses())
	require.EqualValues(t, 1, heartbeat.GetTransportLosses())
	require.Zero(t, heartbeat.GetPacketsDropped())
	require.Zero(t, heartbeat.GetBatchChannelDrops())
	pending := heartbeat.GetEventLossStatus().GetProducer().GetSpool().GetPending()
	counts := make(map[eventsv1.LossKind]uint64, len(pending))
	for _, loss := range pending {
		counts[eventsv1.LossKind(loss.GetKind())] = loss.GetExactEvents()
	}
	require.Equal(t, map[eventsv1.LossKind]uint64{
		eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT: 1,
		eventsv1.LossKind_LOSS_KIND_TRANSPORT:         1,
	}, counts, "analysis attempts assign no event sequence")
}
