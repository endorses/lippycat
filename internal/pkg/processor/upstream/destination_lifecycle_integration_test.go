//go:build all

package upstream_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type lifecycleSink struct{ received chan events.Event }

func (s *lifecycleSink) HandleEvent(ctx context.Context, event events.Event) error {
	select {
	case s.received <- event:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (*lifecycleSink) Flush(context.Context) error { return nil }
func (*lifecycleSink) Close(context.Context) error { return nil }

type lifecycleTLS struct {
	pair      tls.Certificate
	cert, key string
	roots     *x509.CertPool
}

func newLifecycleTLS(t *testing.T) lifecycleTLS {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)
	cert, key := filepath.Join(t.TempDir(), "certificate.pem"), filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	require.NoError(t, os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600))
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return lifecycleTLS{tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}, cert, key, roots}
}

type lifecycleReceiver struct {
	p       *processor.Processor
	address string
	sink    *lifecycleSink
	stop    func()
}

func startLifecycleReceiver(t *testing.T, security lifecycleTLS, destination, id string) lifecycleReceiver {
	t.Helper()
	p, err := processor.New(processor.Config{ProcessorID: id, ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(t.TempDir(), "managed", "filters.yaml"), TLSEnabled: true, TLSClientAuth: true, TLSCAFile: security.cert, TLSCertFile: security.cert, TLSKeyFile: security.key, EventDestinationID: destination, EventIngressProfile: "reliable", EventIngressWALDirectory: filepath.Join(t.TempDir(), "wal"), EventQueueSize: 32, GracefulShutdownTimeout: 100 * time.Millisecond, RelayOrigins: map[string][]string{"edge-relay": {"lifecycle-origin"}}})
	require.NoError(t, err)
	sink := &lifecycleSink{received: make(chan events.Event, 16)}
	require.NoError(t, p.RegisterEventSink(sink, events.KindDNS))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Start(ctx) }()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Error("lifecycle receiver did not join")
		}
	})
	t.Cleanup(stop)
	require.Eventually(t, func() bool { return p.ListenAddr() != "" }, 5*time.Second, time.Millisecond)
	return lifecycleReceiver{p, p.ListenAddr(), sink, stop}
}

// The proxy observes real accepted Open controls and forwards all messages and
// receipts unchanged. It supplies no local acceptance or custody proof.
type lifecycleEventObserver struct {
	eventsv1.UnimplementedEventServiceServer
	client              eventsv1.EventServiceClient
	binding             eventdest.Binding
	accepted            chan *eventsv1.EventIngressOpen
	batches             chan *eventsv1.ProtocolEventBatch
	losses              chan lifecycleLossReceipt
	retireAfterAccepted atomic.Bool
}

type lifecycleLossReceipt struct {
	request *management.EventLossReportRequest
	receipt *management.EventLossReportReceipt
}

type lifecycleManagementObserver struct {
	management.ManagementServiceServer
	losses chan lifecycleLossReceipt
}

func (s *lifecycleManagementObserver) ReportEventLosses(ctx context.Context, request *management.EventLossReportRequest) (*management.EventLossReportReceipt, error) {
	receipt, err := s.ManagementServiceServer.ReportEventLosses(ctx, request)
	if err == nil {
		select {
		case s.losses <- lifecycleLossReceipt{proto.Clone(request).(*management.EventLossReportRequest), proto.Clone(receipt).(*management.EventLossReportReceipt)}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return receipt, err
}

func (s *lifecycleEventObserver) StreamEvents(stream eventsv1.EventService_StreamEventsServer) error {
	if err := eventdest.ValidateRequest(stream.Context(), s.binding.DestinationID); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	bound, err := eventdest.WithBinding(ctx, s.binding)
	if err != nil {
		return err
	}
	// This observer proxies the immediate relay's request without replacing its registered identity.
	const generationKey = "lippycat-event-stream-generation-bin"
	for _, value := range metadata.ValueFromIncomingContext(stream.Context(), generationKey) {
		bound = metadata.AppendToOutgoingContext(bound, generationKey, value)
	}
	peer, err := s.client.StreamEvents(bound)
	if err != nil {
		return err
	}
	headers, err := peer.Header()
	if err != nil {
		return err
	}
	if err := eventdest.VerifyResponse(peer.Context(), headers, s.binding); err != nil {
		return err
	}
	if err := stream.SendHeader(headers); err != nil {
		return err
	}
	// Complete Open synchronously so a controlled post-acceptance retirement
	// has no receive pump to abandon. A subsequent Open proves that the client
	// finished the prior Serve and its accepted callback before retrying.
	message, err := stream.Recv()
	if err != nil {
		return err
	}
	opened := message.GetOpen()
	if opened == nil {
		return status.Error(codes.InvalidArgument, "expected event Open")
	}
	if err := peer.Send(message); err != nil {
		return err
	}
	control, err := peer.Recv()
	if err != nil {
		return err
	}
	if err := stream.Send(control); err != nil {
		return err
	}
	if control.Kind != eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED {
		return status.Error(codes.FailedPrecondition, "receiver did not accept event Open")
	}
	select {
	case s.accepted <- proto.Clone(opened).(*eventsv1.EventIngressOpen):
	case <-ctx.Done():
		return ctx.Err()
	}
	if s.retireAfterAccepted.Swap(false) {
		return status.Error(codes.Unavailable, "controlled post-acceptance stream retirement")
	}
	done := make(chan error, 2)
	go func() {
		for {
			message, err := stream.Recv()
			if err != nil {
				done <- err
				return
			}
			if batch := message.GetBatch(); batch != nil {
				select {
				case s.batches <- proto.Clone(batch).(*eventsv1.ProtocolEventBatch):
				case <-ctx.Done():
					done <- ctx.Err()
					return
				}
			}
			if err := peer.Send(message); err != nil {
				done <- err
				return
			}
		}
	}()
	go func() {
		for {
			control, err := peer.Recv()
			if err != nil {
				done <- err
				return
			}
			if err := stream.Send(control); err != nil {
				done <- err
				return
			}
		}
	}()
	first := <-done
	cancel()
	<-done
	return first
}

func startLifecycleObserver(t *testing.T, receiver lifecycleReceiver, security lifecycleTLS, binding eventdest.Binding) (string, *lifecycleEventObserver, func()) {
	t.Helper()
	conn, err := grpc.NewClient(receiver.address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{security.pair}, RootCAs: security.roots})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	observer := &lifecycleEventObserver{client: eventsv1.NewEventServiceClient(conn), binding: binding, accepted: make(chan *eventsv1.EventIngressOpen, 16), batches: make(chan *eventsv1.ProtocolEventBatch, 32), losses: make(chan lifecycleLossReceipt, 16)}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{security.pair}, ClientCAs: security.roots, ClientAuth: tls.RequireAndVerifyClientCert})))
	management.RegisterManagementServiceServer(server, &lifecycleManagementObserver{receiver.p, observer.losses})
	eventsv1.RegisterEventServiceServer(server, observer)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	stop := sync.OnceFunc(func() {
		server.Stop()
		if err := <-done; !errors.Is(err, grpc.ErrServerStopped) {
			require.NoError(t, err)
		}
	})
	t.Cleanup(stop)
	return listener.Addr().String(), observer, stop
}

func waitLifecycleOpen(t *testing.T, observer *lifecycleEventObserver, node, session string) {
	t.Helper()
	select {
	case open := <-observer.accepted:
		require.NotNil(t, open)
		require.Equal(t, node, open.SourceNodeId)
		require.Equal(t, session, open.ProducerSessionId)
	case <-time.After(10 * time.Second):
		t.Fatal("real upstream receiver did not accept producer Open")
	}
}

type lifecycleOffers struct{ ordinary, loss uint64 }

func lifecycleChildSnapshot(t *testing.T, root string, binding eventdest.Binding, node, session string) (eventspool.SessionPolicy, eventspool.CompletionSnapshot, []*eventsv1.ProtocolEventBatch, lifecycleOffers) {
	t.Helper()
	path := filepath.Join(root, fmt.Sprintf("%x", sha256.Sum256([]byte(node))), fmt.Sprintf("%x", sha256.Sum256([]byte(session))))
	s, err := eventspool.Open(eventspool.Config{Directory: path, DestinationID: binding.DestinationID, AuthoritySPKIFingerprint: binding.AuthoritySPKIFingerprint})
	require.NoError(t, err)
	defer func() { require.NoError(t, s.Close()) }()
	policy, present := s.SessionPolicy()
	require.True(t, present)
	ordinary, err := s.OfferedThrough(node, session)
	require.NoError(t, err)
	loss, err := s.LossOfferedThrough(node, session)
	require.NoError(t, err)
	return policy, s.CompletionSnapshot(), s.Batches(), lifecycleOffers{ordinary, loss}
}

func lifecycleDNS(producer *events.Producer, timestamp int64, uid string) events.Event {
	return producer.Assign(events.NewDNSEvent(events.Envelope{Timestamp: time.Unix(timestamp, 0), UID: uid,
		Flow:         events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53},
		CaptureScope: events.CaptureScopeFull}))
}

func TestEventDestinationActualUpstreamFailoverRestartAndBlockedLossReceipt(t *testing.T) {
	security := newLifecycleTLS(t)
	binding, err := eventdest.LoadBinding("lifecycle-authority", security.cert)
	require.NoError(t, err)
	primary := startLifecycleReceiver(t, security, binding.DestinationID, "primary")
	backup := startLifecycleReceiver(t, security, binding.DestinationID, "backup")
	relay := startLifecycleReceiver(t, security, binding.DestinationID, "edge-relay")
	primaryAddress, firstObserver, stopPrimary := startLifecycleObserver(t, primary, security, binding)
	backupAddress, secondObserver, _ := startLifecycleObserver(t, backup, security, binding)
	managerConfig := upstream.Config{ProcessorID: "edge-relay", ListenAddress: relay.address, Endpoints: []failover.Endpoint{{Address: primaryAddress}, {Address: backupAddress}}, Failover: failover.Config{AttemptTimeout: time.Second, ReconnectAttempts: 0, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond}, ForwardMode: "events", TLSEnabled: true, TLSCAFile: security.cert, TLSCertFile: security.cert, TLSKeyFile: security.key, EventDestination: binding, RequiredEventKinds: []eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_DNS}}
	rootConfig := upstream.EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "routes"), Destination: binding, MaxAge: time.Hour}
	producer, err := events.NewLiveProducer("lifecycle-origin")
	require.NoError(t, err)
	first := lifecycleDNS(producer, 100, "lifecycle-dns")
	manager := upstream.NewManager(managerConfig, nil)
	t.Cleanup(manager.Disconnect)
	router, err := upstream.NewEventRouter(manager, rootConfig)
	require.NoError(t, err)
	require.NoError(t, router.HandleEvent(t.Context(), first))
	require.NoError(t, router.BlockDestination(destinationaccess.ReasonOperatorBlock))
	blocked := router.DestinationAccessStatus().DestinationAccess
	require.NoError(t, router.Close(t.Context()))
	policy, frontier, original, offers := lifecycleChildSnapshot(t, rootConfig.SpoolDirectory, binding, producer.NodeID(), producer.SessionID())
	require.Len(t, original, 1)
	require.Len(t, original[0].Events, 1)
	require.Equal(t, first.Envelope().EventID, original[0].Events[0].EventId)
	router, err = upstream.NewEventRouter(manager, rootConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	require.NoError(t, manager.Start())
	waitLifecycleOpen(t, firstObserver, producer.NodeID(), producer.SessionID())
	require.Eventually(t, func() bool { return manager.ActiveAddress() == primaryAddress && manager.IsConnected() }, 5*time.Second, time.Millisecond)
	require.Equal(t, blocked, router.DestinationAccessStatus().DestinationAccess)
	stopPrimary()
	primary.stop()
	waitLifecycleOpen(t, secondObserver, producer.NodeID(), producer.SessionID())
	require.Eventually(t, func() bool { return manager.ActiveAddress() == backupAddress && manager.IsConnected() }, 5*time.Second, time.Millisecond)
	require.Equal(t, blocked, router.DestinationAccessStatus().DestinationAccess)
	require.True(t, router.HasPendingDurableBatches())
	require.NoError(t, router.Close(t.Context()))
	manager.Disconnect()
	require.Empty(t, firstObserver.batches)
	require.Empty(t, secondObserver.batches)
	gotPolicy, gotFrontier, gotOriginal, gotOffers := lifecycleChildSnapshot(t, rootConfig.SpoolDirectory, binding, producer.NodeID(), producer.SessionID())
	require.Equal(t, policy, gotPolicy)
	require.Equal(t, frontier, gotFrontier)
	require.Equal(t, offers, gotOffers)
	require.Len(t, gotOriginal, 1)
	require.True(t, proto.Equal(original[0], gotOriginal[0]))

	// Omitted intent and a new real connection leave the root blocked.
	manager = upstream.NewManager(managerConfig, nil)
	t.Cleanup(manager.Disconnect)
	router, err = upstream.NewEventRouter(manager, rootConfig)
	require.NoError(t, err)
	secondObserver.retireAfterAccepted.Store(true)
	require.NoError(t, manager.Start())
	waitLifecycleOpen(t, secondObserver, producer.NodeID(), producer.SessionID())
	waitLifecycleOpen(t, secondObserver, producer.NodeID(), producer.SessionID())
	require.Eventually(t, func() bool { return manager.ActiveAddress() == backupAddress && manager.IsConnected() }, 5*time.Second, time.Millisecond)
	require.Equal(t, blocked, router.DestinationAccessStatus().DestinationAccess)
	require.NoError(t, router.Close(t.Context()))
	manager.Disconnect()
	require.Equal(t, blocked, router.DestinationAccessStatus().DestinationAccess)
	require.Empty(t, secondObserver.batches)

	rootConfig.DestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}
	manager = upstream.NewManager(managerConfig, nil)
	t.Cleanup(manager.Disconnect)
	router, err = upstream.NewEventRouter(manager, rootConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	require.NoError(t, manager.Start())
	waitLifecycleOpen(t, secondObserver, producer.NodeID(), producer.SessionID())
	select {
	case delivered := <-backup.sink.received:
		require.Equal(t, first.Envelope().EventID, delivered.Envelope().EventID)
		require.Equal(t, first.Envelope().ProducerSessionID, delivered.Envelope().ProducerSessionID)
		require.Equal(t, first.Envelope().EventSequence, delivered.Envelope().EventSequence)
	case <-time.After(5 * time.Second):
		t.Fatal("fresh authenticated explicit enable did not replay retained event")
	}
	require.Eventually(t, func() bool { return !router.HasPendingDurableBatches() }, 5*time.Second, time.Millisecond)
	require.Equal(t, destinationaccess.Enabled, router.DestinationAccessStatus().DestinationAccess.Mode)
	require.NoError(t, router.BlockDestination(destinationaccess.ReasonPermissionDenied))
	newer := router.DestinationAccessStatus().DestinationAccess
	manager.MarkDisconnected()
	waitLifecycleOpen(t, secondObserver, producer.NodeID(), producer.SessionID())
	require.Equal(t, newer, router.DestinationAccessStatus().DestinationAccess, "accepted reconnect cannot renew the startup enable target")
	second := lifecycleDNS(producer, 101, "blocked-dns")
	require.NoError(t, router.HandleEvent(t.Context(), second), "already assigned input retains an exact omission under a block")
	require.NoError(t, router.Flush(t.Context()))
	select {
	case report := <-secondObserver.losses:
		require.Equal(t, producer.NodeID(), report.request.SourceNodeId)
		require.Equal(t, producer.SessionID(), report.request.ProducerSessionId)
		require.EqualValues(t, 2, report.request.BatchSequence)
		require.Equal(t, report.request.BatchSha256, report.receipt.BatchSha256)
		require.Equal(t, report.request.RegistrationGeneration, report.receipt.RegistrationGeneration)
		require.Equal(t, report.request.SourceNodeId, report.receipt.SourceNodeId)
		require.Equal(t, report.request.ProducerSessionId, report.receipt.ProducerSessionId)
		require.Equal(t, report.request.BatchSequence, report.receipt.BatchSequence)
		require.True(t, report.receipt.Durable)
	case <-time.After(5 * time.Second):
		t.Fatal("actual processor did not acknowledge independent blocked loss report")
	}
	require.True(t, router.HasPendingDurableBatches(), "independent loss receipt cannot advance cumulative stream custody")
	require.Equal(t, newer, router.DestinationAccessStatus().DestinationAccess)
	require.NoError(t, router.Close(t.Context()))
	manager.Disconnect()
	require.Empty(t, backup.sink.received, "joined blocked route cannot publish the second ordinary event")
	finalPolicy, final, remaining, finalOffers := lifecycleChildSnapshot(t, rootConfig.SpoolDirectory, binding, producer.NodeID(), producer.SessionID())
	require.Equal(t, policy, finalPolicy)
	require.EqualValues(t, 2, final.LastEventSequence)
	require.EqualValues(t, 2, final.LastBatchSequence)
	require.EqualValues(t, 1, final.RetiredBatchSequence)
	require.Equal(t, lifecycleOffers{ordinary: 1, loss: 2}, finalOffers)
	require.Len(t, remaining, 1)
	require.Empty(t, remaining[0].Events)
	require.Len(t, remaining[0].Stats.Losses, 1)
	require.EqualValues(t, 2, remaining[0].Stats.Losses[0].EventSequenceRanges[0].First)
	require.EqualValues(t, 2, remaining[0].Stats.Losses[0].EventSequenceRanges[0].Last)
	require.Zero(t, final.Status.PendingLosses)
}
