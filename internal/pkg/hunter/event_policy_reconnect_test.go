//go:build hunter || all

package hunter

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

type policyReplayPeer struct {
	management.UnimplementedManagementServiceServer
	eventsv1.UnimplementedEventServiceServer
	changed              atomic.Bool
	streams              atomic.Int32
	oldFilter, newFilter *management.Filter
	first, replayed      chan *eventsv1.ProtocolEventBatch
	rotated              chan *eventsv1.EventIngressOpen
	allowACK             chan struct{}
}

func (p *policyReplayPeer) RegisterHunter(_ context.Context, req *management.HunterRegistration) (*management.RegistrationResponse, error) {
	filter := p.oldFilter
	if p.changed.Load() {
		filter = p.newFilter
	}
	return &management.RegistrationResponse{Accepted: true, AssignedId: req.HunterId, Filters: []*management.Filter{filter}, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_EVENTS, AcceptedEventApiMajor: 1, AcceptedSemanticProfileRevision: 1, AcceptedEventKinds: []int32{1, 2, 3, 4, 5, 6, 7}}, nil
}
func (p *policyReplayPeer) SubscribeFilters(_ *management.FilterRequest, stream grpc.ServerStreamingServer[management.FilterUpdate]) error {
	<-stream.Context().Done()
	return stream.Context().Err()
}
func (p *policyReplayPeer) Heartbeat(stream grpc.BidiStreamingServer[management.HunterHeartbeat, management.ProcessorHeartbeat]) error {
	for {
		report, err := stream.Recv()
		if err != nil {
			return err
		}
		if err := stream.Send(&management.ProcessorHeartbeat{TimestampNs: report.TimestampNs}); err != nil {
			return err
		}
	}
}
func (p *policyReplayPeer) StreamEvents(stream eventsv1.EventService_StreamEventsServer) error {
	if err := eventdest.ValidateRequest(stream.Context(), eventFixtureReceiverID); err != nil {
		return err
	}
	headers, err := eventdest.ResponseHeaders(eventFixtureReceiverID)
	if err != nil {
		return err
	}
	if err := stream.SendHeader(headers); err != nil {
		return err
	}
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	index := p.streams.Add(1)
	if err := stream.Send(&eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}); err != nil {
		return err
	}
	if index >= 3 {
		select {
		case p.rotated <- first.GetOpen():
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
	for {
		message, err := stream.Recv()
		if err != nil {
			return err
		}
		batch := message.GetBatch()
		if index == 1 {
			select {
			case p.first <- batch:
			case <-stream.Context().Done():
				return stream.Context().Err()
			}
			<-stream.Context().Done()
			return stream.Context().Err()
		}
		if index == 2 {
			select {
			case p.replayed <- batch:
			case <-stream.Context().Done():
				return stream.Context().Err()
			}
			select {
			case <-p.allowACK:
			case <-stream.Context().Done():
				return stream.Context().Err()
			}
		}
		if err := stream.Send(&eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: batch.BatchSequence}); err != nil {
			return err
		}
	}
}

func TestChangedReconnectPolicyDrainsOnlyFencedHistoricalProducer(t *testing.T) {
	peer := &policyReplayPeer{
		oldFilter: &management.Filter{Id: "selection", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true},
		newFilter: &management.Filter{Id: "selection", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "198.51.100.1", Enabled: true},
		first:     make(chan *eventsv1.ProtocolEventBatch, 1), replayed: make(chan *eventsv1.ProtocolEventBatch, 1), rotated: make(chan *eventsv1.EventIngressOpen, 2), allowACK: make(chan struct{}),
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	pair, _, _, roots := eventFixtureTLS(t)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})))
	management.RegisterManagementServiceServer(server, peer)
	eventsv1.RegisterEventServiceServer(server, peer)
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-serveDone) })
	h, err := New(eventFixtureConfig(t, Config{HunterID: "policy-replay", ProcessorAddr: listener.Addr().String(), ForwardMode: "events", EventDeliveryProfile: "reliable", EventSpoolDir: t.TempDir(), Failover: failover.Config{AttemptTimeout: time.Second, RetryInitial: time.Millisecond, RetryMax: time.Millisecond}}))
	require.NoError(t, err)
	h.ctx, h.cancel = context.WithCancel(context.Background())
	require.NoError(t, h.initializeEventForwarding())
	oldDispatcher := h.eventDispatcher
	oldSession := h.eventForwarder.ProducerSessionID()
	// Use the real filter manager and Hunter coordinator. Only physical readers
	// are absent; quiescing, producer close, spool/ACK, rotation and publication
	// execute their production paths.
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{peer.oldFilter}))
	h.connectionManager = connection.New(connection.Config{HunterID: h.config.HunterID, Processors: h.config.Processors, Failover: h.config.Failover, ForwardMode: "events", TLSEnabled: true, TLSCAFile: h.config.TLSCAFile, TLSCertFile: h.config.TLSCertFile, TLSKeyFile: h.config.TLSKeyFile}, h.statsCollector, h.filterManager, h.captureManager, h, h.handleFlowControl)
	h.connectionManager.SetEventForwarder(h.eventForwarder)
	h.connectionManager.Start(h.ctx, &h.wg)
	stopped := make(chan struct{})
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			h.cancel()
			h.connectionManager.Stop()
			h.wg.Wait()
			h.eventRuntime.Close()
			require.NoError(t, h.eventDispatcher.Close(context.Background()))
			require.NoError(t, h.eventSpool.Close())
			require.NoError(t, h.Close())
			close(stopped)
		})
	}
	t.Cleanup(stop)
	readyCtx, readyCancel := context.WithTimeout(h.ctx, 2*time.Second)
	defer readyCancel()
	_, err = h.connectionManager.WaitAcceptedMode(readyCtx)
	require.NoError(t, err)
	// This fixture feeds an existing producer directly instead of Start's
	// analyzeEvents loop; its historical observed session has resolved startup.
	h.eventAnalysisStarted.Store(true)
	event := events.NewDNSEvent(events.Envelope{Timestamp: time.Unix(1, 0), NodeID: h.config.HunterID, UID: "old-policy-flow", CaptureScope: events.CaptureScopeFiltered, Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53}})
	require.True(t, oldDispatcher.Enqueue(event))
	var oldBatch *eventsv1.ProtocolEventBatch
	select {
	case oldBatch = <-peer.first:
	case <-time.After(2 * time.Second):
		t.Fatal("initial producer did not offer its event")
	}
	require.Equal(t, oldSession, oldBatch.ProducerSessionId)
	require.True(t, h.eventSpool.HasPending(), "Send without ACK must retain historical custody")
	peer.changed.Store(true)
	h.connectionManager.MarkDisconnected()
	var replay *eventsv1.ProtocolEventBatch
	select {
	case replay = <-peer.replayed:
	case <-time.After(2 * time.Second):
		t.Fatal("changed policy deadlocked before historical replay")
	}
	require.True(t, proto.Equal(oldBatch, replay), "historical replay must preserve original session and content")
	oldFilters := h.filterManager.GetFilters()
	require.Len(t, oldFilters, 1)
	require.True(t, proto.Equal(peer.oldFilter, oldFilters[0]), "new policy must not publish before old custody ACK")
	require.False(t, oldDispatcher.Enqueue(event), "historical replay must start only after the old producer closes")
	if h.eventMu.TryRLock() {
		h.eventMu.RUnlock()
		t.Fatal("new production boundary opened while old custody is awaiting ACK")
	}
	require.True(t, h.eventSpool.HasPending())
	close(peer.allowACK)
	select {
	case open := <-peer.rotated:
		require.NotEqual(t, oldSession, open.ProducerSessionId)
	case <-time.After(2 * time.Second):
		t.Fatal("ACK did not release policy rotation and replacement stream")
	}
	currentFilters := h.filterManager.GetFilters()
	require.Len(t, currentFilters, 1)
	require.True(t, proto.Equal(peer.newFilter, currentFilters[0]))
	require.False(t, h.eventSpool.HasPending())
	stop()
	<-stopped
}
