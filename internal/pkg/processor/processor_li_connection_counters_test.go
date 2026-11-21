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
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestLIConnectionCounterTypedMergePreservesQueueAndIndependentInterfaces(t *testing.T) {
	for _, state := range []string{"legacy literal", "zero", "exact maximum", "connection overflow", "x2 overflow", "x3 overflow"} {
		t.Run(state, func(t *testing.T) {
			count := func(value uint64) uint64 {
				if state == "zero" {
					return 0
				}
				if state != "legacy literal" {
					return math.MaxUint64
				}
				return value
			}
			metadata := func(owner string) *management.DiagnosticCounterMetadata {
				if state == "legacy literal" {
					return nil
				}
				return &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: owner, CountersSaturated: state == owner+" overflow"}
			}
			inputMetadata := func(owner string) (string, bool) {
				if state == "legacy literal" {
					return "", true
				}
				return owner, state == owner+" overflow"
			}
			connectionEpoch, connectionSaturated := inputMetadata("connection")
			x2Epoch, x2Saturated := inputMetadata("x2")
			x3Epoch, x3Saturated := inputMetadata("x3")
			sent := time.Unix(100, 2000000)
			ack := time.Unix(101, 3000000)
			keepalive := func(epoch string, saturated bool, base uint64) delivery.InterfaceKeepaliveStats {
				return delivery.InterfaceKeepaliveStats{CounterEpoch: epoch, CountersSaturated: saturated, Enabled: true, TimeP1: 2 * time.Second, TimeP2: 3 * time.Second, LastSequence: 41, LastSent: sent, LastValidACK: ack, ACKAge: 4 * time.Second, Sent: count(base + 1), Acknowledged: count(base + 2), Timeouts: count(base + 3), Disconnected: count(base + 4), Reconnected: count(base + 5), ReconnectReason: "transport failure"}
			}
			conn := delivery.DestinationStats{CounterEpoch: connectionEpoch, CountersSaturated: connectionSaturated, ConnectionState: "disconnected", LastError: "connection unavailable", ConnectAttempts: count(1), ConnectFailures: count(2), WriteErrors: count(3), X2Connections: 5, X3Connections: 7, X2Keepalive: keepalive(x2Epoch, x2Saturated, 10), X3Keepalive: keepalive(x3Epoch, x3Saturated, 20)}
			destination := destinationDeliveryStatsProto(delivery.DestinationDeliveryStats{CounterEpoch: "queue", CountersSaturated: true, X2Sent: 11, X3Sent: 13, QueueDepth: 2, X2QueueDepth: 1, X3QueueDepth: 1, X2QueueCapacity: 3, X3QueueCapacity: 4, X2QueueBytes: 17, X3QueueBytes: 19, X2QueueByteCapacity: 23, X3QueueByteCapacity: 29, DroppedByReason: map[string]uint64{"queue_overflow": 31}, DroppedBytesByReason: map[string]uint64{"queue_overflow": 37}, LastError: "queue error"})
			unknown := protowire.AppendVarint(protowire.AppendTag(nil, 19000, protowire.VarintType), 43)
			destination.ProtoReflect().SetUnknown(unknown)
			destination.DiagnosticCounters.ProtoReflect().SetUnknown(unknown)
			expected := proto.Clone(destination).(*management.LIDestinationDeliveryStats)
			expected.ConnectionState = "disconnected"
			expected.LastConnectionError = "connection unavailable"
			expected.ConnectAttempts = count(1)
			expected.ConnectFailures = count(2)
			expected.WriteErrors = count(3)
			expected.X2Connections = 5
			expected.X3Connections = 7
			expected.ConnectionCounters = metadata("connection")
			expectedKeepalive := func(owner string, base uint64) *management.LIInterfaceKeepaliveStats {
				return &management.LIInterfaceKeepaliveStats{DiagnosticCounters: metadata(owner), Enabled: true, IntervalMs: 2000, TimeoutMs: 3000, LastProbeUnixMs: 100002, LastAckUnixMs: 101003, AckAgeMs: 4000, Sent: count(base + 1), Acknowledged: count(base + 2), Timeouts: count(base + 3), Disconnected: count(base + 4), Reconnected: count(base + 5), ReconnectReason: "transport failure"}
			}
			expected.X2Keepalive = expectedKeepalive("x2", 10)
			expected.X3Keepalive = expectedKeepalive("x3", 20)
			populateDeliveryConnectionStats(destination, conn)
			require.True(t, proto.Equal(expected, destination), "%s", destination)
			require.True(t, processorcount.ValidMetadata(destination.DiagnosticCounters))
			require.True(t, destination.DiagnosticCounters.CountersSaturated)
			require.Equal(t, state != "legacy literal", processorcount.ValidMetadata(destination.ConnectionCounters))
			require.Equal(t, state == "connection overflow", destination.ConnectionCounters.GetCountersSaturated())
			require.Equal(t, state == "x2 overflow", destination.X2Keepalive.DiagnosticCounters.GetCountersSaturated())
			require.Equal(t, state == "x3 overflow", destination.X3Keepalive.DiagnosticCounters.GetCountersSaturated())
			require.Equal(t, unknown, []byte(destination.ProtoReflect().GetUnknown()))
			require.Equal(t, unknown, []byte(destination.DiagnosticCounters.ProtoReflect().GetUnknown()))
			require.EqualValues(t, 31, destination.DroppedByReason["queue_overflow"])
			require.EqualValues(t, 37, destination.DroppedBytesByReason["queue_overflow"])
			require.Equal(t, "queue error", destination.LastQueueError)
			if destination.ConnectionCounters != nil {
				destination.ConnectionCounters.CounterEpoch = "changed"
				destination.X2Keepalive.DiagnosticCounters.CounterEpoch = "changed"
				destination.X3Keepalive.DiagnosticCounters.CounterEpoch = "changed"
				fresh := &management.LIDestinationDeliveryStats{}
				populateDeliveryConnectionStats(fresh, conn)
				require.Equal(t, "connection", fresh.ConnectionCounters.CounterEpoch)
				require.Equal(t, "x2", fresh.X2Keepalive.DiagnosticCounters.CounterEpoch)
				require.Equal(t, "x3", fresh.X3Keepalive.DiagnosticCounters.CounterEpoch)
			}
			// A legacy replacement clears the preceding connection/interface metadata,
			// without clearing the separately owned delivery queue.
			populateDeliveryConnectionStats(destination, delivery.DestinationStats{})
			require.Nil(t, destination.ConnectionCounters)
			require.Nil(t, destination.X2Keepalive.DiagnosticCounters)
			require.Nil(t, destination.X3Keepalive.DiagnosticCounters)
			require.Equal(t, "queue", destination.DiagnosticCounters.CounterEpoch)
			require.EqualValues(t, 31, destination.DroppedByReason["queue_overflow"])
		})
	}
	require.Nil(t, deliveryKeepaliveStats(delivery.InterfaceKeepaliveStats{}).DiagnosticCounters)
}

func TestLIConnectionCounterActualManagerStatusWireAndDestinationLifetimes(t *testing.T) {
	// These listeners provide bounded local connection failures, not MDF delivery
	// or keepalive acknowledgements. Positive keepalive values above are typed
	// mapping fixtures; protocol outcomes are exercised by delivery's own tests.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	replacementListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	config := delivery.DefaultConfig()
	certDir := filepath.Join("..", "..", "..", "test", "testcerts", "li")
	config.TLSCertFile = filepath.Join(certDir, "delivery-client-cert.pem")
	config.TLSKeyFile = filepath.Join(certDir, "delivery-client-key.pem")
	config.TLSCAFile = filepath.Join(certDir, "ca-cert.pem")
	config.DialTimeout = 50 * time.Millisecond
	config.X2KeepaliveEnabled = true
	config.X3KeepaliveEnabled = true
	manager, err := delivery.NewManager(config)
	require.NoError(t, err)
	clientConfig := delivery.DefaultClientConfig()
	clientConfig.QueueSize = 1
	clientConfig.ShutdownTimeout = 10 * time.Millisecond
	client := delivery.NewClient(manager, clientConfig)
	require.NoError(t, client.Err())
	oldClient, oldManager := liDeliveryClient, liDeliveryMgr
	liDeliveryClient, liDeliveryMgr = client, manager
	t.Cleanup(func() {
		client.Stop()
		manager.Stop()
		require.NoError(t, listener.Close())
		require.NoError(t, replacementListener.Close())
		liDeliveryClient, liDeliveryMgr = oldClient, oldManager
	})
	p := &Processor{liManager: li.NewManager(li.ManagerConfig{Enabled: true}, nil)}
	p.hunterManager = hunter.NewManager("connection-counters", 1, nil)
	p.statsCollector = stats.NewCollector("connection-counters", &p.packetsReceived, &p.packetsForwarded)
	did, managerOnly := uuid.New(), uuid.New()
	port := listener.Addr().(*net.TCPAddr).Port
	for _, id := range []uuid.UUID{did, managerOnly} {
		require.NoError(t, manager.AddDestination(&li.Destination{DID: id, Address: "127.0.0.1", Port: port}))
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
	clientEpoch := initial.DiagnosticCounters.CounterEpoch
	epochs := func(value *management.LIDestinationDeliveryStats) []string {
		t.Helper()
		require.NotNil(t, value)
		require.True(t, processorcount.ValidMetadata(value.ConnectionCounters))
		require.True(t, processorcount.ValidMetadata(value.X2Keepalive.DiagnosticCounters))
		require.True(t, processorcount.ValidMetadata(value.X3Keepalive.DiagnosticCounters))
		return []string{value.ConnectionCounters.CounterEpoch, value.X2Keepalive.DiagnosticCounters.CounterEpoch, value.X3Keepalive.DiagnosticCounters.CounterEpoch}
	}
	originalEpochs := epochs(initial.Destinations[did.String()])
	otherEpochs := epochs(initial.Destinations[managerOnly.String()])
	unique := map[string]bool{clientEpoch: true}
	for _, epoch := range append(originalEpochs, otherEpochs...) {
		require.False(t, unique[epoch], "all owners have independent lifetimes")
		unique[epoch] = true
	}
	for _, id := range []uuid.UUID{did, managerOnly} {
		value := initial.Destinations[id.String()]
		require.Nil(t, value.DiagnosticCounters)
		require.True(t, value.X2Keepalive.Enabled)
		require.True(t, value.X3Keepalive.Enabled)
		require.Zero(t, value.X2Keepalive.Sent)
		require.Zero(t, value.X3Keepalive.Acknowledged)
	}
	require.Eventually(t, func() bool {
		value, err := manager.Stats(did)
		return err == nil && value.ConnectAttempts > 0 && value.ConnectFailures > 0
	}, 5*time.Second, time.Millisecond, "the actual manager must observe a failed local TLS connection")
	failed := publish()
	require.Positive(t, failed.Destinations[did.String()].ConnectAttempts)
	require.Positive(t, failed.Destinations[did.String()].ConnectFailures)
	require.Equal(t, originalEpochs, epochs(failed.Destinations[did.String()]))
	require.Nil(t, failed.Destinations[did.String()].DiagnosticCounters)
	xid := uuid.New()
	require.NoError(t, client.SendX2(xid, []uuid.UUID{did}, []byte("queued")))
	queued := publish()
	queueEpoch := queued.Destinations[did.String()].DiagnosticCounters.CounterEpoch
	require.NotEmpty(t, queueEpoch)
	require.False(t, unique[queueEpoch])
	require.Equal(t, originalEpochs, epochs(queued.Destinations[did.String()]))
	require.Equal(t, clientEpoch, queued.DiagnosticCounters.CounterEpoch)
	require.EqualValues(t, 1, queued.Destinations[did.String()].X2QueueDepth)
	queued.Destinations[did.String()].ConnectionCounters.CounterEpoch = "changed"
	queued.Destinations[did.String()].X2Keepalive.DiagnosticCounters.CounterEpoch = "changed"
	queued.Destinations[did.String()].X3Keepalive.DiagnosticCounters.CounterEpoch = "changed"
	queued.Destinations[did.String()].DiagnosticCounters.CounterEpoch = "changed"
	fresh := publish()
	require.Equal(t, originalEpochs, epochs(fresh.Destinations[did.String()]))
	require.Equal(t, queueEpoch, fresh.Destinations[did.String()].DiagnosticCounters.CounterEpoch)
	require.NoError(t, manager.UpdateDestination(&li.Destination{DID: did, Address: "127.0.0.1", Port: replacementListener.Addr().(*net.TCPAddr).Port}))
	updated := publish()
	require.Equal(t, originalEpochs, epochs(updated.Destinations[did.String()]))
	require.Equal(t, queueEpoch, updated.Destinations[did.String()].DiagnosticCounters.CounterEpoch)
	require.Equal(t, clientEpoch, updated.DiagnosticCounters.CounterEpoch)
	require.Equal(t, otherEpochs, epochs(updated.Destinations[managerOnly.String()]))
	require.NoError(t, manager.RemoveDestination(did))
	withoutManager := publish()
	require.Contains(t, withoutManager.Destinations, did.String(), "a client queue may outlive its connection manager entry")
	require.Nil(t, withoutManager.Destinations[did.String()].ConnectionCounters)
	require.Nil(t, withoutManager.Destinations[did.String()].X2Keepalive)
	require.Equal(t, queueEpoch, withoutManager.Destinations[did.String()].DiagnosticCounters.CounterEpoch)
	require.NoError(t, manager.AddDestination(&li.Destination{DID: did, Address: "127.0.0.1", Port: port}))
	readded := publish()
	newEpochs := epochs(readded.Destinations[did.String()])
	for i, epoch := range newEpochs {
		require.NotEqual(t, originalEpochs[i], epoch)
	}
	require.Equal(t, queueEpoch, readded.Destinations[did.String()].DiagnosticCounters.CounterEpoch)
	require.Equal(t, clientEpoch, readded.DiagnosticCounters.CounterEpoch)
	require.Equal(t, otherEpochs, epochs(readded.Destinations[managerOnly.String()]))
	require.EqualValues(t, 1, readded.Destinations[did.String()].X2QueueDepth)
	for _, value := range []*management.LIDestinationDeliveryStats{fresh.Destinations[did.String()], readded.Destinations[did.String()]} {
		require.False(t, value.ConnectionCounters.CountersSaturated)
		require.False(t, value.X2Keepalive.DiagnosticCounters.CountersSaturated)
		require.False(t, value.X3Keepalive.DiagnosticCounters.CountersSaturated)
		require.False(t, value.DiagnosticCounters.CountersSaturated)
	}
	require.Equal(t, originalEpochs, epochs(fresh.Destinations[did.String()]))
	require.Nil(t, initial.Destinations[did.String()].DiagnosticCounters)
	liDeliveryMgr = nil
	queueOnly := publish()
	require.Nil(t, queueOnly.Destinations[did.String()].ConnectionCounters)
	require.Nil(t, queueOnly.Destinations[did.String()].X2Keepalive)
	require.Equal(t, queueEpoch, queueOnly.Destinations[did.String()].DiagnosticCounters.CounterEpoch)
}
