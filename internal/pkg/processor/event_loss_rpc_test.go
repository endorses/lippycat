//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/eventloss"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/processor/downstream"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

func lossRegistration(t *testing.T, p *Processor) *management.RegistrationResponse {
	t.Helper()
	caps := eventForwardingCapabilities(2)
	caps.LossReportVersion = eventloss.Version
	response, err := p.RegisterHunter(context.Background(), &management.HunterRegistration{HunterId: "node-a", EventForwarding: caps})
	require.NoError(t, err)
	require.Equal(t, eventloss.Version, response.LossReportVersion)
	require.Len(t, response.LossReportGeneration, eventloss.GenerationBytes)
	return response
}
func lossRequest(t *testing.T, b *eventsv1.ProtocolEventBatch, r *management.RegistrationResponse, profile eventsv1.IngressProfile) *management.EventLossReportRequest {
	t.Helper()
	payload, digest, err := eventloss.Encode(b)
	require.NoError(t, err)
	return &management.EventLossReportRequest{Version: eventloss.Version, SenderNodeId: b.SourceNodeId, RegistrationGeneration: r.LossReportGeneration, SourceNodeId: b.SourceNodeId, ProducerSessionId: b.ProducerSessionId, BatchSequence: b.BatchSequence, EncodedBatch: payload, BatchSha256: digest[:], IngressProfile: uint32(profile)}
}
func TestEventLossRPCFencesRegistrationAndObservesVolatileReceipts(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	registration := lossRegistration(t, p)
	b := sparseLossCarrier(t, 3)
	req := lossRequest(t, b, registration, eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY)
	receipt, err := p.ReportEventLosses(context.Background(), req)
	require.NoError(t, err)
	require.False(t, receipt.Durable)
	require.NoError(t, eventloss.ValidateReceipt(req, receipt))
	_, err = p.ReportEventLosses(context.Background(), req)
	require.NoError(t, err)
	observed := p.statsCollector.GetProto().EventLossReports
	require.Equal(t, uint64(1), observed.UniqueReports)
	require.Equal(t, uint64(1), observed.TransportLosses)
	require.Empty(t, p.eventIngress.sessions)
	fresh := lossRegistration(t, p)
	require.NotEqual(t, registration.LossReportGeneration, fresh.LossReportGeneration)
	_, err = p.ReportEventLosses(context.Background(), req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Equal(t, uint64(1), p.eventLossReportStatus().UniqueReports)
	req.RegistrationGeneration = fresh.LossReportGeneration
	_, err = p.ReportEventLosses(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, uint64(1), p.eventLossReportStatus().UniqueReports)
	req.SourceNodeId = "other-origin"
	_, err = p.ReportEventLosses(context.Background(), req)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

type lossObservedEventService struct {
	eventsv1.EventServiceServer
	batches chan *eventsv1.ProtocolEventBatch
}
type lossObservedEventStream struct {
	eventsv1.EventService_StreamEventsServer
	batches chan *eventsv1.ProtocolEventBatch
}

func (s *lossObservedEventStream) Recv() (*eventsv1.EventIngressMessage, error) {
	message, err := s.EventService_StreamEventsServer.Recv()
	if err == nil && message.GetBatch() != nil {
		s.batches <- proto.Clone(message.GetBatch()).(*eventsv1.ProtocolEventBatch)
	}
	return message, err
}
func (s *lossObservedEventService) StreamEvents(stream eventsv1.EventService_StreamEventsServer) error {
	return s.EventServiceServer.StreamEvents(&lossObservedEventStream{stream, s.batches})
}

func TestEventLossRPCPausedRealProcessorPreservesOrderedCustody(t *testing.T) {
	for _, profile := range []string{"memory_only", "reliable"} {
		for _, lostReceipt := range []bool{false, true} {
			name := profile
			if lostReceipt {
				name += "_lost_receipt_reconnect"
			}
			t.Run(name, func(t *testing.T) { testEventLossPausedProcessor(t, profile, lostReceipt) })
		}
	}
}
func testEventLossPausedProcessor(t *testing.T, profile string, lostReceipt bool) {
	pki := newRelayTestPKI(t)
	serverPair, certificate, key := pki.identity(t, "central")
	clientPair, _, _ := pki.identity(t, "node-a")
	config := Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", EventIngressProfile: profile, EventIngressWALDirectory: filepath.Join(t.TempDir(), "custody"), EventIngressWALMaxBytes: 1 << 20, TLSEnabled: true, TLSClientAuth: true, TLSCAFile: pki.caFile, TLSCertFile: certificate, TLSKeyFile: key}
	var binding eventdest.Binding
	if profile == "reliable" {
		config.EventDestinationID = "central"
		var err error
		binding, err = eventdest.LoadBinding(config.EventDestinationID, certificate)
		require.NoError(t, err)
	}
	p, err := newTestProcessor(t, config)
	require.NoError(t, err)
	var initialWALSize int64
	if p.eventIngress.wal != nil {
		initialWALSize = p.eventIngress.wal.size // A bound WAL owns a format header, not an ordinary batch.
	}
	require.NoError(t, p.eventDispatcher.Start(context.Background()))
	var flow atomic.Int32
	flow.Store(int32(data.FlowControl_FLOW_PAUSE))
	p.eventIngress.flowControl = flow.Load
	listener := bufconn.Listen(1 << 20)
	var reportCalls atomic.Int32
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverPair}, ClientCAs: pki.pool, ClientAuth: tls.RequireAndVerifyClientCert})), grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		response, err := handler(ctx, req)
		if info.FullMethod == "/lippycat.management.ManagementService/ReportEventLosses" {
			call := reportCalls.Add(1)
			if lostReceipt && call == 1 && err == nil {
				return nil, status.Error(codes.Unavailable, "injected lost receipt after commit")
			}
		}
		return response, err
	}))
	management.RegisterManagementServiceServer(server, p)
	observed := &lossObservedEventService{EventServiceServer: p.eventService, batches: make(chan *eventsv1.ProtocolEventBatch, 4)}
	eventsv1.RegisterEventServiceServer(server, observed)
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, listener.Close()); <-serveDone })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := grpc.DialContext(ctx, "passthrough:///loss-test", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: "central", Certificates: []tls.Certificate{clientPair}, RootCAs: pki.pool})), grpc.WithBlock())
	require.NoError(t, err)
	defer func() { require.NoError(t, conn.Close()) }()
	mgmt := management.NewManagementServiceClient(conn)
	caps := eventForwardingCapabilities(2)
	caps.LossReportVersion = 1
	register := func() *management.RegistrationResponse {
		registration, err := mgmt.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "node-a", EventForwarding: caps})
		require.NoError(t, err)
		return registration
	}
	registration := register()
	payload := ingressBatch(t, 1, 1)
	payload.Stats = &eventsv1.EventBatchStats{}
	loss := sparseLossCarrier(t, 2)
	lossBytes, lossDigest, err := eventloss.Encode(loss)
	require.NoError(t, err)
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir(), MaxBytes: 1 << 20, DestinationID: binding.DestinationID, AuthoritySPKIFingerprint: binding.AuthoritySPKIFingerprint})
	require.NoError(t, err)
	defer func() { require.NoError(t, spool.Close()) }()
	ingressProfile := eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY
	if profile == "reliable" {
		ingressProfile = eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE
		require.NoError(t, spool.BindSessionPolicy(eventspool.SessionPolicy{Version: 2, DestinationID: binding.DestinationID, AuthoritySPKIFingerprint: binding.AuthoritySPKIFingerprint, SourceNodeID: payload.SourceNodeId, ProducerSessionID: payload.ProducerSessionId, DeliveryProfile: profile, SemanticRevision: 1}))
	}
	producer, err := eventforwarding.New(eventforwarding.Config{Destination: binding, SemanticProfileRevision: 1, SourceNodeID: payload.SourceNodeId, ProducerSessionID: payload.ProducerSessionId, Profile: ingressProfile, EventKinds: []eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_DNS}}, spool)
	require.NoError(t, err)
	_, err = producer.Enqueue(payload)
	require.NoError(t, err)
	_, err = producer.Enqueue(loss)
	require.NoError(t, err)
	var activeCancel context.CancelFunc
	var activeDone chan error
	start := func() {
		streamCtx, cancelStream := context.WithCancel(ctx)
		if binding != (eventdest.Binding{}) {
			var err error
			streamCtx, err = eventdest.WithBinding(streamCtx, binding)
			require.NoError(t, err)
		}
		stream, err := eventsv1.NewEventServiceClient(conn).StreamEvents(streamCtx)
		require.NoError(t, err)
		done := make(chan error, 1)
		token := append([]byte(nil), registration.LossReportGeneration...)
		go func() {
			done <- producer.ServeNegotiatedWithLossReporter(streamCtx, stream, cancelStream, []eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_DNS}, func() error { return nil }, eventloss.Reporter(mgmt, "node-a", token, uint32(ingressProfile)))
		}()
		activeCancel = cancelStream
		activeDone = done
	}
	t.Cleanup(func() {
		if activeCancel != nil {
			activeCancel()
		}
		if activeDone != nil {
			<-activeDone
		}
	})
	start()
	require.Eventually(t, func() bool {
		response, err := mgmt.GetHunterStatus(ctx, &management.StatusRequest{})
		return err == nil && response.GetProcessorStats().GetEventLossReports().GetUniqueReports() == 1
	}, 3*time.Second, time.Millisecond)
	if lostReceipt {
		select {
		case err := <-activeDone:
			require.ErrorContains(t, err, "injected lost receipt")
			activeDone = nil
		case <-ctx.Done():
			t.Fatal("sender did not observe lost receipt")
		}
		require.True(t, spool.HasPending())
		registration = register()
		start()
		require.Eventually(t, func() bool { return reportCalls.Load() >= 2 }, 3*time.Second, time.Millisecond)
	}
	report := p.EventLossReports()
	require.Equal(t, profile == "reliable", report.Durable)
	require.Len(t, report.Reports, 1)
	require.True(t, proto.Equal(loss, report.Reports[0]))
	p.eventIngress.mu.Lock()
	sessions := len(p.eventIngress.sessions)
	var currentWALSize int64
	if p.eventIngress.wal != nil {
		currentWALSize = p.eventIngress.wal.size
	}
	p.eventIngress.mu.Unlock()
	require.Zero(t, sessions)
	require.Equal(t, initialWALSize, currentWALSize, "loss-only progress cannot append ordinary batches while paused")
	require.Empty(t, observed.batches)
	offered, err := spool.OfferedThrough(payload.SourceNodeId, payload.ProducerSessionId)
	require.NoError(t, err)
	require.Zero(t, offered)
	retained, err := spool.BatchesAfter(payload.SourceNodeId, payload.ProducerSessionId, 0, 2)
	require.NoError(t, err)
	require.Len(t, retained, 2)
	require.True(t, proto.Equal(payload, retained[0]))
	encoded, digest, err := eventloss.Encode(retained[1])
	require.NoError(t, err)
	require.Equal(t, lossBytes, encoded)
	require.Equal(t, lossDigest, digest)
	flow.Store(int32(data.FlowControl_FLOW_RESUME))
	require.Eventually(t, func() bool { return !spool.HasPending() }, 3*time.Second, time.Millisecond)
	require.Equal(t, uint64(1), p.eventLossReportStatus().UniqueReports)
	var ordinary []*eventsv1.ProtocolEventBatch
	for range 2 {
		select {
		case b := <-observed.batches:
			ordinary = append(ordinary, b)
		case <-ctx.Done():
			t.Fatal("ordered replay did not complete")
		}
	}
	require.True(t, proto.Equal(payload, ordinary[0]))
	require.True(t, proto.Equal(loss, ordinary[1]))
}

func TestEventLossCapabilityOfferUsesExactVersion(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	for _, offered := range []uint32{0, 1, 2} {
		version, generation, err := p.negotiateLossReports(context.Background(), "node-a", &management.EventForwardingCapabilities{LossReportVersion: offered}, management.ForwardingMode_FORWARDING_MODE_EVENTS)
		require.NoError(t, err)
		if offered == 1 {
			require.Equal(t, uint32(1), version)
			require.Len(t, generation, 32)
		} else {
			require.Zero(t, version)
			require.Empty(t, generation)
		}
	}
	version, generation, err := p.negotiateLossReports(context.Background(), "node-a", &management.EventForwardingCapabilities{LossReportVersion: 1}, management.ForwardingMode_FORWARDING_MODE_PACKETS)
	require.NoError(t, err)
	require.Zero(t, version)
	require.Empty(t, generation)
}

func TestEventLossRPCRelayDelegationAndRegistrationFence(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", RelayOrigins: map[string][]string{"relay": {"node-a"}}})
	require.NoError(t, err)
	token := make([]byte, 32)
	token[0] = 1
	contract := downstream.ForwardingContract{LossReportVersion: 1, LossReportGeneration: token, Mode: management.ForwardingMode_FORWARDING_MODE_EVENTS, EventAPIMajor: 1, SemanticProfileRevision: 1, EventKinds: []int32{2}}
	require.NoError(t, p.downstreamManager.Register("relay", "127.0.0.1:1", "test", contract))
	b := sparseLossCarrier(t, 3)
	req := lossRequest(t, b, &management.RegistrationResponse{LossReportGeneration: token}, eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY)
	req.SenderNodeId = "relay"
	receipt, err := p.ReportEventLosses(context.Background(), req)
	require.NoError(t, err)
	require.NoError(t, eventloss.ValidateReceipt(req, receipt))
	changed := proto.Clone(b).(*eventsv1.ProtocolEventBatch)
	changed.SourceNodeId = "unassigned-origin"
	changed.Stats.Losses[0].SourceNodeId = changed.SourceNodeId
	denied := lossRequest(t, changed, &management.RegistrationResponse{LossReportGeneration: token}, eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY)
	denied.SenderNodeId = "relay"
	_, err = p.ReportEventLosses(context.Background(), denied)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Equal(t, uint64(1), p.eventLossReportStatus().UniqueReports)
	replacement := make([]byte, 32)
	replacement[0] = 2
	contract.LossReportGeneration = replacement
	require.NoError(t, p.downstreamManager.Register("relay", "127.0.0.1:1", "test", contract))
	_, err = p.ReportEventLosses(context.Background(), req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	req.RegistrationGeneration = replacement
	_, err = p.ReportEventLosses(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, uint64(1), p.eventLossReportStatus().UniqueReports)
}
func TestEventLossRPCBindsRegistrationCertificateWithoutNodeIDSANConstraint(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	pki := newRelayTestPKI(t)
	serverPair, _, _ := pki.identity(t, "central")
	address := serveRelayTestProcessor(t, p, serverPair, pki.pool)
	client := func(pair tls.Certificate) management.ManagementServiceClient {
		connection, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, RootCAs: pki.pool})))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, connection.Close()) })
		return management.NewManagementServiceClient(connection)
	}
	// Existing deployments intentionally share a common hunter certificate among
	// independently named configured capture nodes.
	pair, _, _ := pki.identity(t, "hunter")
	same := client(pair)
	sameReconnect := client(pair)
	otherPair, _, _ := pki.identity(t, "hunter")
	different := client(otherPair)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	caps := eventForwardingCapabilities(2)
	caps.LossReportVersion = 1
	register := func(peer management.ManagementServiceClient) *management.RegistrationResponse {
		response, err := peer.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "dns-edge", EventForwarding: caps})
		require.NoError(t, err)
		require.Equal(t, uint32(1), response.LossReportVersion)
		return response
	}
	first := register(same)
	b := sparseLossCarrier(t, 1)
	b.SourceNodeId = "dns-edge"
	b.Stats.Losses[0].SourceNodeId = "dns-edge"
	req := lossRequest(t, b, first, eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY)
	receipt, err := sameReconnect.ReportEventLosses(ctx, req)
	require.NoError(t, err)
	require.NoError(t, eventloss.ValidateReceipt(req, receipt))
	_, err = different.ReportEventLosses(ctx, req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	// Even the valid nonce cannot move from its verified registration to an
	// unverified direct call. A new registration deliberately replaces ownership.
	_, err = p.ReportEventLosses(context.Background(), req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	replacement := register(different)
	require.NotEqual(t, first.LossReportGeneration, replacement.LossReportGeneration)
	_, err = same.ReportEventLosses(ctx, req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	req.RegistrationGeneration = replacement.LossReportGeneration
	_, err = same.ReportEventLosses(ctx, req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = different.ReportEventLosses(ctx, req)
	require.NoError(t, err)
	require.Equal(t, uint64(1), p.eventLossReportStatus().UniqueReports)
}
