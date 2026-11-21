//go:build (processor || tap || all) && li

package processor

import (
	"math"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/li/delivery"
	"github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"github.com/endorses/lippycat/internal/pkg/processor/stats"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestLIDeliveryCounterTypedSnapshotsPreserveMappingAndOwnership(t *testing.T) {
	for _, state := range []string{"legacy literal", "zero", "exact maximum", "positive overflow"} {
		t.Run(state, func(t *testing.T) {
			count := func(value uint64) uint64 {
				if state == "zero" {
					return 0
				}
				if state == "exact maximum" || state == "positive overflow" {
					return math.MaxUint64
				}
				return value
			}
			epoch := "client"
			if state == "legacy literal" {
				epoch = ""
			}
			saturated := state == "positive overflow" || state == "legacy literal"
			first := time.Unix(123, 4000000)
			input := delivery.ClientStats{CounterEpoch: epoch, CountersSaturated: saturated, X2Queued: count(1), X3Queued: count(2), X2Sent: count(3), X3Sent: count(4), X2Dropped: count(5), X3Dropped: count(6), Retries: count(7), DroppedBytes: count(8), UncertainWrites: count(9), UncertainBytes: count(10), DroppedByReason: map[string]uint64{"queue_overflow": count(11)}, DroppedBytesByReason: map[string]uint64{"queue_overflow": count(12)}, QueueDepth: 13, QueueBytes: 14, PhysicalQueueBytes: 15, FirstDroppedAt: first, FirstDroppedUnixNano: first.UnixNano()}
			var metadata *management.DiagnosticCounterMetadata
			if epoch != "" {
				metadata = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: epoch, CountersSaturated: saturated}
			}
			expected := &management.LIDeliveryStats{DiagnosticCounters: metadata, X2EnqueueCalls: count(1), X3EnqueueCalls: count(2), X2Written: count(3), X3Written: count(4), X2Dropped: count(5), X3Dropped: count(6), Retries: count(7), DroppedBytes: count(8), UncertainWrites: count(9), UncertainBytes: count(10), DroppedByReason: map[string]uint64{"queue_overflow": count(11)}, DroppedBytesByReason: map[string]uint64{"queue_overflow": count(12)}, QueueDepth: 13, QueueBytes: 14, PhysicalQueueBytes: 15, FirstDroppedUnixMs: 123004}
			got := deliveryStatsProto(input)
			require.True(t, proto.Equal(expected, got), "%s", got)
			require.Equal(t, epoch != "", processorcount.ValidMetadata(got.DiagnosticCounters))
			input.DroppedByReason["queue_overflow"] = 99
			input.DroppedBytesByReason["queue_overflow"] = 99
			require.Equal(t, count(11), got.DroppedByReason["queue_overflow"])
			require.Equal(t, count(12), got.DroppedBytesByReason["queue_overflow"])
			got.DroppedByReason["queue_overflow"] = 100
			got.DroppedBytesByReason["queue_overflow"] = 100
			require.EqualValues(t, 99, input.DroppedByReason["queue_overflow"])
			require.EqualValues(t, 99, input.DroppedBytesByReason["queue_overflow"])
			if got.DiagnosticCounters != nil {
				got.DiagnosticCounters.CounterEpoch = "changed"
				require.Equal(t, epoch, deliveryStatsProto(input).DiagnosticCounters.CounterEpoch)
			}

			queueEpoch := "destination"
			if state == "legacy literal" {
				queueEpoch = ""
			}
			queue := delivery.DestinationDeliveryStats{CounterEpoch: queueEpoch, CountersSaturated: saturated, X2Sent: count(1), X3Sent: count(2), X2Dropped: count(3), X3Dropped: count(4), Retries: count(5), DroppedBytes: count(6), X3Expired: count(7), UncertainWrites: count(8), UncertainBytes: count(9), DroppedByReason: map[string]uint64{"expired": count(10)}, DroppedBytesByReason: map[string]uint64{"expired": count(11)}, QueueDepth: 12, X2QueueCapacity: 13, X3QueueCapacity: 14, X2QueueDepth: 15, X3QueueDepth: 16, X2QueueBytes: 17, X3QueueBytes: 18, X2InFlightBytes: 19, X3InFlightBytes: 20, X2QueueByteCapacity: 21, X3QueueByteCapacity: 22, OldestQueuedAge: 23 * time.Millisecond, X2OldestAge: 24 * time.Millisecond, X3OldestAge: 25 * time.Millisecond, LastSuccess: first, LastError: "queue unavailable"}
			metadata = nil
			if queueEpoch != "" {
				metadata = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: queueEpoch, CountersSaturated: saturated}
			}
			wantQueue := &management.LIDestinationDeliveryStats{DiagnosticCounters: metadata, X2Written: count(1), X3Written: count(2), X2Dropped: count(3), X3Dropped: count(4), Retries: count(5), DroppedBytes: count(6), X3Expired: count(7), UncertainWrites: count(8), UncertainBytes: count(9), DroppedByReason: map[string]uint64{"expired": count(10)}, DroppedBytesByReason: map[string]uint64{"expired": count(11)}, QueueDepth: 12, X2QueueCapacity: 13, X3QueueCapacity: 14, X2QueueDepth: 15, X3QueueDepth: 16, X2QueueBytes: 17, X3QueueBytes: 18, X2InFlightBytes: 19, X3InFlightBytes: 20, X2QueueByteCapacity: 21, X3QueueByteCapacity: 22, OldestQueuedAgeMs: 23, X2OldestAgeMs: 24, X3OldestAgeMs: 25, LastWriteUnixMs: 123004, LastQueueError: "queue unavailable", ConnectionState: "unknown"}
			gotQueue := destinationDeliveryStatsProto(queue)
			require.True(t, proto.Equal(wantQueue, gotQueue), "%s", gotQueue)
			require.Equal(t, queueEpoch != "", processorcount.ValidMetadata(gotQueue.DiagnosticCounters))
			queue.DroppedByReason["expired"] = 99
			queue.DroppedBytesByReason["expired"] = 99
			require.Equal(t, count(10), gotQueue.DroppedByReason["expired"])
			require.Equal(t, count(11), gotQueue.DroppedBytesByReason["expired"])
			gotQueue.DroppedByReason["expired"] = 100
			gotQueue.DroppedBytesByReason["expired"] = 100
			require.EqualValues(t, 99, queue.DroppedByReason["expired"])
			require.EqualValues(t, 99, queue.DroppedBytesByReason["expired"])
			if gotQueue.DiagnosticCounters != nil {
				gotQueue.DiagnosticCounters.CounterEpoch = "changed"
				require.Equal(t, queueEpoch, destinationDeliveryStatsProto(queue).DiagnosticCounters.CounterEpoch)
			}
		})
	}
	for _, clientSaturated := range []bool{false, true} {
		for _, queueSaturated := range []bool{false, true} {
			client := deliveryStatsProto(delivery.ClientStats{CounterEpoch: "client", CountersSaturated: clientSaturated, X2Sent: math.MaxUint64})
			queue := destinationDeliveryStatsProto(delivery.DestinationDeliveryStats{CounterEpoch: "queue", CountersSaturated: queueSaturated, X2Sent: math.MaxUint64})
			require.Equal(t, clientSaturated, client.DiagnosticCounters.CountersSaturated)
			require.Equal(t, queueSaturated, queue.DiagnosticCounters.CountersSaturated)
			require.NotEqual(t, client.DiagnosticCounters.CounterEpoch, queue.DiagnosticCounters.CounterEpoch)
		}
	}
}

func TestLIDeliveryCounterActualClientStatusWireAndReplacementLifetimes(t *testing.T) {
	// This loopback listener deliberately supplies no TLS endpoint. It gives a
	// real retry path without depending on an external service or physical capture.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	config := delivery.DefaultConfig()
	certDir := filepath.Join("..", "..", "..", "test", "testcerts", "li")
	config.TLSCertFile = filepath.Join(certDir, "delivery-client-cert.pem")
	config.TLSKeyFile = filepath.Join(certDir, "delivery-client-key.pem")
	config.TLSCAFile = filepath.Join(certDir, "ca-cert.pem")
	config.DialTimeout = 50 * time.Millisecond
	config.X2KeepaliveEnabled = true
	manager, err := delivery.NewManager(config)
	require.NoError(t, err)
	clientConfig := delivery.DefaultClientConfig()
	clientConfig.QueueSize = 1
	clientConfig.SendTimeout = 50 * time.Millisecond
	clientConfig.ShutdownTimeout = 10 * time.Millisecond
	client := delivery.NewClient(manager, clientConfig)
	require.NoError(t, client.Err())
	clients := []*delivery.Client{client}
	oldClient, oldManager := liDeliveryClient, liDeliveryMgr
	liDeliveryClient, liDeliveryMgr = client, manager
	t.Cleanup(func() {
		for _, c := range clients {
			c.Stop()
		}
		manager.Stop()
		require.NoError(t, listener.Close())
		liDeliveryClient, liDeliveryMgr = oldClient, oldManager
	})
	p := &Processor{liManager: li.NewManager(li.ManagerConfig{Enabled: true}, nil)}
	p.hunterManager = hunter.NewManager("delivery-counters", 1, nil)
	p.statsCollector = stats.NewCollector("delivery-counters", &p.packetsReceived, &p.packetsForwarded)
	did, other, managerOnly := uuid.New(), uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{did, other, managerOnly} {
		require.NoError(t, manager.AddDestination(&li.Destination{DID: id, Address: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}))
	}
	publish := func() *management.LIDeliveryStats {
		t.Helper()
		response, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
		require.NoError(t, err)
		require.NotNil(t, response.ProcessorStats)
		require.NotNil(t, response.ProcessorStats.LiDelivery)
		wire, err := proto.Marshal(response)
		require.NoError(t, err)
		var received management.StatusResponse
		require.NoError(t, proto.Unmarshal(wire, &received))
		require.True(t, proto.Equal(response.ProcessorStats.LiDelivery, received.ProcessorStats.LiDelivery))
		return received.ProcessorStats.LiDelivery
	}
	initial := publish()
	require.True(t, processorcount.ValidMetadata(initial.DiagnosticCounters))
	require.False(t, initial.DiagnosticCounters.CountersSaturated)
	require.Zero(t, initial.X2EnqueueCalls)
	clientEpoch := initial.DiagnosticCounters.CounterEpoch
	for _, id := range []uuid.UUID{did, other, managerOnly} {
		require.Contains(t, initial.Destinations, id.String())
		require.Nil(t, initial.Destinations[id.String()].DiagnosticCounters, "a known connection is not a delivery-queue owner")
	}
	xid := uuid.New()
	require.NoError(t, client.SendX2(xid, []uuid.UUID{did, other}, []byte("first")))
	require.NoError(t, client.SendX2(xid, []uuid.UUID{did}, []byte("second")))
	queued := publish()
	require.EqualValues(t, 2, queued.X2EnqueueCalls)
	require.EqualValues(t, 1, queued.X2Dropped)
	require.EqualValues(t, 2, queued.QueueDepth)
	require.EqualValues(t, 5, queued.DroppedBytes)
	require.EqualValues(t, 1, queued.DroppedByReason["queue_overflow"])
	require.EqualValues(t, 5, queued.DroppedBytesByReason["queue_overflow"])
	queueEpoch := queued.Destinations[did.String()].DiagnosticCounters.CounterEpoch
	otherEpoch := queued.Destinations[other.String()].DiagnosticCounters.CounterEpoch
	require.NotEmpty(t, queueEpoch)
	require.NotEmpty(t, otherEpoch)
	require.NotEqual(t, clientEpoch, queueEpoch)
	require.NotEqual(t, queueEpoch, otherEpoch)
	require.Equal(t, clientEpoch, queued.DiagnosticCounters.CounterEpoch)
	require.False(t, queued.DiagnosticCounters.CountersSaturated)
	require.False(t, queued.Destinations[did.String()].DiagnosticCounters.CountersSaturated)
	require.Nil(t, queued.Destinations[managerOnly.String()].DiagnosticCounters)
	maxAge, budget, reserved := client.ResourceLimits()
	require.Equal(t, maxAge.Milliseconds(), queued.X3MaxAgeMs)
	require.Equal(t, budget, queued.MemoryBudgetBytes)
	require.Equal(t, reserved, queued.ReservedMemoryBytes)
	require.NotNil(t, queued.X2Journal)
	require.NotNil(t, queued.X3Journal)
	require.True(t, queued.Destinations[managerOnly.String()].X2Keepalive.Enabled)
	queued.DiagnosticCounters.CounterEpoch = "mutated"
	queued.DroppedByReason["queue_overflow"] = 999
	queued.DroppedBytesByReason["queue_overflow"] = 999
	queued.Destinations[did.String()].DiagnosticCounters.CounterEpoch = "mutated"
	queued.Destinations[did.String()].DroppedByReason["queue_overflow"] = 999
	queued.Destinations[did.String()].DroppedBytesByReason["queue_overflow"] = 999
	fresh := publish()
	require.Equal(t, clientEpoch, fresh.DiagnosticCounters.CounterEpoch)
	require.Equal(t, queueEpoch, fresh.Destinations[did.String()].DiagnosticCounters.CounterEpoch)
	require.EqualValues(t, 1, fresh.DroppedByReason["queue_overflow"])
	require.EqualValues(t, 5, fresh.Destinations[did.String()].DroppedBytesByReason["queue_overflow"])
	client.Start()
	require.Eventually(t, func() bool { return client.Stats().Retries > 0 && client.DestinationStats()[did].Retries > 0 }, 5*time.Second, time.Millisecond, "actual queued delivery must reach the unavailable TLS endpoint")
	retried := publish()
	require.Positive(t, retried.Retries)
	require.Positive(t, retried.Destinations[did.String()].Retries)
	require.Zero(t, retried.X2Written)
	require.Equal(t, clientEpoch, retried.DiagnosticCounters.CounterEpoch)
	require.Equal(t, queueEpoch, retried.Destinations[did.String()].DiagnosticCounters.CounterEpoch)
	client.RemoveDestination(did)
	removed := publish()
	require.Contains(t, removed.Destinations, did.String(), "manager may retain independent connection state")
	require.Nil(t, removed.Destinations[did.String()].DiagnosticCounters)
	require.Equal(t, clientEpoch, removed.DiagnosticCounters.CounterEpoch)
	require.Equal(t, otherEpoch, removed.Destinations[other.String()].DiagnosticCounters.CounterEpoch)
	require.EqualValues(t, 1, removed.DroppedByReason["destination_removed"])
	require.NoError(t, client.SendX2(xid, []uuid.UUID{did}, []byte("replacement")))
	replacedQueue := publish()
	require.NotEqual(t, queueEpoch, replacedQueue.Destinations[did.String()].DiagnosticCounters.CounterEpoch)
	require.Equal(t, clientEpoch, replacedQueue.DiagnosticCounters.CounterEpoch)
	require.Equal(t, otherEpoch, replacedQueue.Destinations[other.String()].DiagnosticCounters.CounterEpoch)
	require.Zero(t, replacedQueue.Destinations[did.String()].X2Dropped)
	require.Nil(t, removed.Destinations[did.String()].DiagnosticCounters)
	client.Stop()
	stoppedEpoch := client.Stats().CounterEpoch
	require.Equal(t, clientEpoch, stoppedEpoch)
	replacement := delivery.NewClient(manager, clientConfig)
	require.NoError(t, replacement.Err())
	clients = append(clients, replacement)
	liDeliveryClient = replacement
	replacedClient := publish()
	require.True(t, processorcount.ValidMetadata(replacedClient.DiagnosticCounters))
	require.NotEqual(t, clientEpoch, replacedClient.DiagnosticCounters.CounterEpoch)
	require.Zero(t, replacedClient.X2EnqueueCalls)
	require.Zero(t, replacedClient.X2Dropped)
	require.False(t, replacedClient.DiagnosticCounters.CountersSaturated)
	for _, id := range []uuid.UUID{did, other, managerOnly} {
		require.Nil(t, replacedClient.Destinations[id.String()].DiagnosticCounters)
	}
	require.Equal(t, clientEpoch, fresh.DiagnosticCounters.CounterEpoch)
	require.Equal(t, queueEpoch, fresh.Destinations[did.String()].DiagnosticCounters.CounterEpoch)
	liDeliveryClient = nil
	disabled := &management.ProcessorStats{}
	p.populateLIDeliveryStats(disabled)
	require.Nil(t, disabled.LiDelivery)
	p.populateLIDeliveryStats(nil)
	liDeliveryClient = replacement
	disabledProcessor := &Processor{}
	disabledProcessor.populateLIDeliveryStats(disabled)
	require.Nil(t, disabled.LiDelivery)
}
