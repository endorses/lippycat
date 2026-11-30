//go:build all

package hunter

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

// Only ACK transmission is withheld; management, authenticated Open, event
// admission and receiver WAL commitment are delegated to the real processor.
func startDestinationACKGate(t *testing.T, receiver *failoverProcessorRuntime, pair tls.Certificate, roots *x509.CertPool, binding eventdest.Binding) (string, <-chan struct{}, func()) {
	t.Helper()
	conn, err := grpc.NewClient(receiver.address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: roots})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	gate := &finiteEventGate{client: eventsv1.NewEventServiceClient(conn), block: true, entered: make(chan struct{}), binding: binding}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots})))
	management.RegisterManagementServiceServer(server, receiver.p)
	eventsv1.RegisterEventServiceServer(server, gate)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	stop := sync.OnceFunc(func() {
		server.Stop()
		if err := <-done; !errors.Is(err, grpc.ErrServerStopped) {
			require.NoError(t, err)
		}
	})
	t.Cleanup(stop)
	return listener.Addr().String(), gate.entered, stop
}

func startDestinationHunter(t *testing.T, config Config) (*Hunter, func()) {
	t.Helper()
	h, err := New(config)
	require.NoError(t, err)
	require.NoError(t, h.captureManager.PrepareBuffer())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Start(ctx) }()
	stop := sync.OnceFunc(func() {
		before := h.eventSpool.CompletionSnapshot()
		blockedPending := before.Status.DestinationAccessPresent && before.Status.DestinationAccess.Mode == destinationaccess.Blocked && (before.Status.PendingRecords != 0 || before.Status.PendingLosses != 0)
		retained := h.eventSpool.Batches()
		policy, policyPresent := h.eventSpool.SessionPolicy()
		cancel()
		select {
		case err := <-done:
			if blockedPending {
				// This fixture deliberately forbids ordinary retained delivery.
				// Its drain deadline preserves custody instead of claiming success.
				require.ErrorIs(t, err, huntershutdown.ErrIncompleteDelivery)
				require.ErrorIs(t, err, context.DeadlineExceeded)
				var outcome *huntershutdown.Error
				require.ErrorAs(t, err, &outcome)
				require.True(t, outcome.OwnerJoined)
				require.NoError(t, h.terminalError())
				after := h.eventSpool.CompletionSnapshot()
				require.Equal(t, before.SourceNodeID, after.SourceNodeID)
				require.Equal(t, before.ProducerSessionID, after.ProducerSessionID)
				require.Equal(t, before.LastEventSequence, after.LastEventSequence)
				require.Equal(t, before.LastBatchSequence, after.LastBatchSequence)
				require.Equal(t, before.RetiredBatchSequence, after.RetiredBatchSequence)
				require.Equal(t, before.Status.DestinationAccess, after.Status.DestinationAccess)
				require.Equal(t, before.Status.PendingRecords, after.Status.PendingRecords)
				require.Equal(t, before.Status.PendingLosses, after.Status.PendingLosses)
				require.Equal(t, before.Status.LogicalBytes, after.Status.LogicalBytes)
				got := h.eventSpool.Batches()
				require.Len(t, got, len(retained))
				for i := range retained {
					require.True(t, proto.Equal(retained[i], got[i]))
				}
				gotPolicy, gotPresent := h.eventSpool.SessionPolicy()
				require.Equal(t, policyPresent, gotPresent)
				require.Equal(t, policy, gotPolicy)
			} else {
				require.NoError(t, err)
			}
		case <-time.After(10 * time.Second):
			t.Error("event destination hunter did not join")
		}
		require.NoError(t, h.Close())
	})
	t.Cleanup(stop)
	return h, stop
}

func waitDestinationEndpoint(t *testing.T, h *Hunter, endpoint string) {
	t.Helper()
	require.Eventually(t, func() bool {
		selection := h.statsCollector.ToProto(0).GetProcessorSelection()
		return selection.GetState() == "connected" && selection.GetActiveEndpoint() == endpoint
	}, 10*time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return h.captureManager.ActiveCaptureEpoch() != "" }, time.Second, time.Millisecond)
}

func assertDestinationCustody(t *testing.T, h *Hunter, policy eventspool.SessionPolicy, blocked destinationaccess.State, original []*eventsv1.ProtocolEventBatch) {
	t.Helper()
	gotPolicy, present := h.eventSpool.SessionPolicy()
	require.True(t, present)
	require.Equal(t, policy, gotPolicy)
	require.Equal(t, blocked, h.eventSpool.Status().DestinationAccess)
	got := h.eventSpool.Batches()
	require.Len(t, got, len(original))
	for i := range original {
		require.True(t, proto.Equal(original[i], got[i]))
	}
	h.eventMu.RLock()
	dispatcher := h.eventDispatcher
	h.eventMu.RUnlock()
	before := h.eventSpool.CompletionSnapshot()
	packets, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	blockedPacket := eventFixtureInActiveCapture(t, h, packets[4])
	require.True(t, h.captureManager.GetPacketBuffer().Send(blockedPacket))
	drain, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, h.captureManager.GetPacketBuffer().Drain(drain), "consumer-acknowledged barrier joins real blocked packet analysis")
	require.False(t, dispatcher.Enqueue(terminalFaultDNSEvent("blocked-new-identity.test")))
	require.NoError(t, dispatcher.Flush(t.Context()))
	after := h.eventSpool.CompletionSnapshot()
	require.Equal(t, before.LastEventSequence, after.LastEventSequence)
	require.Equal(t, before.LastBatchSequence, after.LastBatchSequence)
	require.False(t, h.eventDestinationProductionAllowed())
	require.NoError(t, h.terminalError())
}

func TestEventDestinationActualFailoverRestartPreservesBlockedCustodyAndEnableTarget(t *testing.T) {
	pair, certificate, key, roots := eventFixtureTLS(t)
	binding := eventFixtureBinding(t, certificate)
	makeReceiver := func(id string) *failoverProcessorRuntime {
		return startFailoverProcessor(t, processor.Config{
			ProcessorID: id, ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(t.TempDir(), "managed", "filters.yaml"),
			TLSEnabled: true, TLSClientAuth: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key,
			EventIngressProfile: "reliable", EventDestinationID: binding.DestinationID,
			EventIngressWALDirectory: filepath.Join(t.TempDir(), "wal"), EventQueueSize: 32, GracefulShutdownTimeout: 100 * time.Millisecond,
		}, pair, roots)
	}
	primary, backup := makeReceiver("access-primary"), makeReceiver("access-backup")
	installFailoverFilter(t, primary)
	installFailoverFilter(t, backup)
	primaryAddress, ackHeld, stopPrimaryRoute := startDestinationACKGate(t, primary, pair, roots, binding)
	config := Config{
		CaptureInterfaces: emptyPathCaptureInterfaces(t), HunterID: "access-edge",
		Processors: []failover.Endpoint{{Address: primaryAddress}, {Address: backup.address}},
		Failover:   failover.Config{AttemptTimeout: time.Second, ReconnectAttempts: 0, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond},
		BufferSize: 32, BatchSize: 1, BatchTimeout: 10 * time.Millisecond, SendTimeout: time.Second, NoFilterPolicy: "deny",
		ForwardMode: "events", EventDeliveryProfile: "reliable", EventSpoolDir: t.TempDir(), EventSpoolMaxAge: time.Hour, EventDestination: binding,
		TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key,
	}
	h, stop := startDestinationHunter(t, config)
	waitDestinationEndpoint(t, h, primaryAddress)
	packets, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	request := eventFixtureInActiveCapture(t, h, packets[3])
	require.True(t, h.captureManager.GetPacketBuffer().Send(request))
	observed := primary.sink.nextNTP(t)
	require.NotEmpty(t, observed.Envelope().EventID)
	select {
	case <-ackHeld:
	case <-time.After(5 * time.Second):
		t.Fatal("actual receiver did not commit the retained event before its held ACK")
	}
	firstDelivery := h.statsCollector.ToProto(0).GetEventLossStatus().GetProducer()
	require.NotNil(t, firstDelivery.GetDelivery())
	require.NotEmpty(t, firstDelivery.Delivery.CounterEpoch)
	require.EqualValues(t, 1, firstDelivery.Delivery.Version)
	require.EqualValues(t, 1, firstDelivery.Delivery.BatchSendAttempts)
	require.EqualValues(t, 1, firstDelivery.Delivery.EventProductSendAttempts)
	require.Zero(t, firstDelivery.Delivery.AcknowledgedBatches, "receiver commitment with a withheld ACK does not retire sender custody")
	require.Zero(t, firstDelivery.Delivery.AcknowledgedEventProducts)
	require.EqualValues(t, 1, firstDelivery.Spool.RetentionVersion)
	require.True(t, firstDelivery.Spool.RetentionAvailable)
	require.EqualValues(t, 1, firstDelivery.Spool.PendingRecords)
	require.Positive(t, firstDelivery.Spool.LogicalRecordBytes)
	require.Positive(t, firstDelivery.Spool.PhysicalRecordBytes)
	require.Equal(t, "known", firstDelivery.Spool.OldestAgeState)
	require.NoError(t, h.eventSpool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	blocked := h.eventSpool.Status().DestinationAccess
	original := h.eventSpool.Batches()
	require.NotEmpty(t, original)
	policy, present := h.eventSpool.SessionPolicy()
	require.True(t, present)
	physicalEpoch := h.captureManager.ActiveCaptureEpoch()
	assertDestinationCustody(t, h, policy, blocked, original)
	stopPrimaryRoute()
	primary.stop()
	waitDestinationEndpoint(t, h, backup.address)
	require.Equal(t, physicalEpoch, h.captureManager.ActiveCaptureEpoch(), "same-destination route failover does not replace physical capture")
	assertDestinationCustody(t, h, policy, blocked, original)
	afterFailover := h.statsCollector.ToProto(0).GetEventLossStatus().GetProducer()
	require.True(t, proto.Equal(firstDelivery.Delivery, afterFailover.Delivery), "a blocked replacement route neither resets nor manufactures delivery attempts")
	reportedStats := func(h *Hunter, retired, legacyDrops uint64) *management.HunterStats {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, h.connectionManager.PublishHeartbeat(ctx))
		status, err := backup.client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: h.config.HunterID})
		require.NoError(t, err)
		topology, err := backup.client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, status.Hunters, 1)
		require.Len(t, topology.GetProcessor().GetHunters(), 1)
		for _, connected := range []*management.ConnectedHunter{status.Hunters[0], topology.Processor.Hunters[0]} {
			require.Equal(t, h.config.HunterID, connected.GetHunterId())
			stats := connected.GetStats()
			require.NotNil(t, stats)
			require.NotNil(t, stats.CaptureQueueRetiredPacketProducts)
			require.Equal(t, retired, stats.GetCaptureQueueRetiredPacketProducts())
			require.Equal(t, legacyDrops, stats.GetPacketsDropped())
			require.Equal(t, legacyDrops, stats.GetBatchChannelDrops())
			require.Zero(t, stats.GetBatchQueueRefusedPacketProducts())
			require.Zero(t, stats.GetRetirementDiscards())
			require.Zero(t, stats.GetAnalysisLosses())
		}
		return status.Hunters[0].Stats
	}
	// The hunter retired one physical input on each route before event selection.
	remoteDelivery := reportedStats(h, 2, 0).GetEventLossStatus().GetProducer()
	require.True(t, proto.Equal(afterFailover.Delivery, remoteDelivery.GetDelivery()), "actual heartbeat and receiver status preserve the source client's measurement owner")
	require.Equal(t, afterFailover.Spool.PendingRecords, remoteDelivery.GetSpool().GetPendingRecords())
	stop()
	require.Empty(t, backup.sink.received, "joined blocked route cannot deliver retained ordinary payload")

	// A complete restart and a real accepted Open on another endpoint preserve
	// the delivery session/custody and saved block, but mint a new physical epoch.
	restarted, stopRestarted := startDestinationHunter(t, config)
	waitDestinationEndpoint(t, restarted, backup.address)
	require.NotEqual(t, physicalEpoch, restarted.captureManager.ActiveCaptureEpoch())
	reportedStats(restarted, 0, 0)
	// The previous owner's original is stale before the destination gate.
	// Only that refusal contributes to the historical post-capture drop count.
	require.True(t, restarted.captureManager.GetPacketBuffer().Send(request))
	assertDestinationCustody(t, restarted, policy, blocked, original)
	reportedStats(restarted, 2, 1)
	restored := restarted.statsCollector.ToProto(0).GetEventLossStatus().GetProducer()
	require.NotEqual(t, firstDelivery.Delivery.CounterEpoch, restored.GetDelivery().GetCounterEpoch())
	require.Zero(t, restored.Delivery.BatchSendAttempts, "retained records cannot reconstruct historical send attempts")
	require.Zero(t, restored.Delivery.AcknowledgedBatches)
	require.Equal(t, "restored_unknown", restored.Spool.OldestAgeState)
	require.Zero(t, restored.Spool.OldestAgeNs)
	require.Equal(t, firstDelivery.Spool.LogicalRecordBytes, restored.Spool.LogicalRecordBytes)
	stopRestarted()
	require.Empty(t, backup.sink.received, "omitted intent remains blocked through a joined restart")

	config.EventDestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}
	enabled, stopEnabled := startDestinationHunter(t, config)
	waitDestinationEndpoint(t, enabled, backup.address)
	replayed := backup.sink.nextNTP(t)
	require.Equal(t, observed.Envelope().EventID, replayed.Envelope().EventID)
	require.Equal(t, observed.Envelope().ProducerSessionID, replayed.Envelope().ProducerSessionID)
	require.Equal(t, observed.Envelope().EventSequence, replayed.Envelope().EventSequence)
	require.Equal(t, observed.Envelope().Timestamp, replayed.Envelope().Timestamp)
	require.Eventually(t, func() bool { return !enabled.eventSpool.HasPending() }, 5*time.Second, time.Millisecond, "real receiver ACK settles the original retained batches")
	settled := enabled.statsCollector.ToProto(0).GetEventLossStatus().GetProducer()
	require.NotEqual(t, restored.Delivery.CounterEpoch, settled.GetDelivery().GetCounterEpoch())
	require.EqualValues(t, len(original), settled.Delivery.AcknowledgedBatches)
	var eventProducts uint64
	for _, batch := range original {
		eventProducts += uint64(len(batch.Events))
	}
	require.Equal(t, eventProducts, settled.Delivery.AcknowledgedEventProducts)
	require.Equal(t, "empty", settled.Spool.OldestAgeState)
	require.Zero(t, settled.Spool.PendingRecords)
	require.Zero(t, settled.Spool.LogicalRecordBytes)
	require.Equal(t, destinationaccess.Enabled, enabled.eventSpool.Status().DestinationAccess.Mode)
	require.NoError(t, enabled.eventSpool.BlockDestination(destinationaccess.ReasonPermissionDenied))
	newer := enabled.eventSpool.Status().DestinationAccess
	require.NotEqual(t, blocked.Generation, newer.Generation)
	beforeReconnect := enabled.connectionManager.Status().LastConnected
	enabled.connectionManager.MarkDisconnected()
	require.Eventually(t, func() bool {
		state := enabled.connectionManager.Status()
		return state.State == "connected" && state.ActiveEndpoint == backup.address && state.LastConnected.After(beforeReconnect)
	}, 10*time.Second, time.Millisecond, "real reconnect must finish another authenticated Open")
	require.Equal(t, newer, enabled.eventSpool.Status().DestinationAccess, "successful startup enable cannot renew itself against a later block")
	highWater := enabled.eventSpool.CompletionSnapshot()
	assertDestinationCustody(t, enabled, policy, newer, nil)
	require.Equal(t, highWater.LastEventSequence, enabled.eventSpool.CompletionSnapshot().LastEventSequence)
	stopEnabled()
	require.Empty(t, backup.sink.received)
	require.Zero(t, primary.p.GetStats().TotalPacketsReceived)
	require.Zero(t, backup.p.GetStats().TotalPacketsReceived)
}
