//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/eventregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

type eventRegistrationFixture struct {
	p       *Processor
	address string
	pki     relayTestPKI
	ctx     context.Context
}

func newEventRegistrationFixture(t *testing.T, reliable bool, opts ...grpc.ServerOption) *eventRegistrationFixture {
	t.Helper()
	pki := newRelayTestPKI(t)
	serverPair, cert, key := pki.identity(t, "central")
	cfg := Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true,
		TLSCAFile: pki.caFile, TLSCertFile: cert, TLSKeyFile: key,
		RelayOrigins: map[string][]string{"relay": {"node-a"}, "second-relay": {"node-a"}},
	}
	if reliable {
		cfg.EventIngressProfile = "reliable"
		cfg.EventDestinationID = "central"
		cfg.EventIngressWALDirectory = filepath.Join(t.TempDir(), "custody")
	}
	p, err := newTestProcessor(t, cfg)
	require.NoError(t, err)
	require.NoError(t, p.eventDispatcher.Start(t.Context()))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	if reliable {
		binding, err := eventdest.LoadBinding(cfg.EventDestinationID, cert)
		require.NoError(t, err)
		ctx, err = eventdest.WithBinding(ctx, binding)
		require.NoError(t, err)
	}
	return &eventRegistrationFixture{p, serveRelayTestProcessor(t, p, serverPair, pki.pool, opts...), pki, ctx}
}

func (f *eventRegistrationFixture) dial(t *testing.T, pair tls.Certificate) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(f.address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, RootCAs: f.pki.pool,
	})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	return conn
}

func (f *eventRegistrationFixture) register(conn *grpc.ClientConn, id string, relay bool) error {
	_, err := f.registerVersion(conn, id, relay, 0)
	return err
}

func (f *eventRegistrationFixture) registerVersion(conn *grpc.ClientConn, id string, relay bool, version uint32) ([]byte, error) {
	client := management.NewManagementServiceClient(conn)
	caps := eventForwardingCapabilities(int32(eventsv1.EventKind_EVENT_KIND_DNS))
	caps.EventStreamRegistrationVersion = version
	var response interface {
		GetAccepted() bool
		GetError() string
		GetEventStreamRegistrationVersion() uint32
		GetEventStreamGeneration() []byte
	}
	var err error
	if relay {
		response, err = client.RegisterProcessor(f.ctx, &management.ProcessorRegistration{ProcessorId: id, ListenAddress: "127.0.0.1:1", EventForwarding: caps})
	} else {
		response, err = client.RegisterHunter(f.ctx, &management.HunterRegistration{HunterId: id, EventForwarding: caps})
	}
	if err != nil {
		return nil, err
	}
	if !response.GetAccepted() {
		return nil, status.Error(codes.FailedPrecondition, response.GetError())
	}
	if response.GetEventStreamRegistrationVersion() != version {
		return nil, status.Error(codes.FailedPrecondition, "expected event registration version was not selected")
	}
	return response.GetEventStreamGeneration(), nil
}

func (f *eventRegistrationFixture) open(t *testing.T, conn *grpc.ClientConn, source, session, relay string) (eventsv1.EventService_StreamEventsClient, error) {
	t.Helper()
	return f.openWithGeneration(t, conn, source, session, relay, nil)
}

func (f *eventRegistrationFixture) openWithGeneration(t *testing.T, conn *grpc.ClientConn, source, session, relay string, generation []byte) (eventsv1.EventService_StreamEventsClient, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(f.ctx)
	t.Cleanup(cancel)
	ctx = eventregistration.WithGeneration(ctx, generation)
	stream, err := eventsv1.NewEventServiceClient(conn).StreamEvents(ctx)
	require.NoError(t, err)
	open := eventIngressOpen(source, eventsv1.EventKind_EVENT_KIND_DNS)
	open.Profile = f.p.eventIngress.profile
	open.ProducerSessionId = session
	open.RelayNodeId = relay
	require.NoError(t, stream.Send(&eventsv1.EventIngressMessage{Message: &eventsv1.EventIngressMessage_Open{Open: open}}))
	response, err := stream.Recv()
	if err == nil {
		require.Equal(t, eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, response.GetKind())
		require.NoError(t, eventregistration.VerifyAcceptance(ctx, stream))
	}
	return stream, err
}

func sendRegisteredEvent(t *testing.T, stream eventsv1.EventService_StreamEventsClient, batch *eventsv1.ProtocolEventBatch) {
	t.Helper()
	require.NoError(t, stream.Send(&eventsv1.EventIngressMessage{Message: &eventsv1.EventIngressMessage_Batch{Batch: batch}}))
	ack, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, ack.GetKind())
	require.Equal(t, batch.BatchSequence, ack.GetCumulativeAckSequence())
}

func TestOrdinaryEventRegistrationBindsImmediatePeerAndDelegatedOrigins(t *testing.T) {
	f := newEventRegistrationFixture(t, false)
	// Operators may use one certificate for many logical nodes. Equality is
	// tied to the registered leaf, including across distinct connections.
	pair, _, _ := f.pki.identity(t, "shared")
	a := f.dial(t, pair)
	b := f.dial(t, pair)
	otherPair, _, _ := f.pki.identity(t, "shared")
	other := f.dial(t, otherPair)
	payload := ingressBatch(t, 1, 1)
	for _, r := range []struct {
		id    string
		relay bool
	}{
		{"node-a", false}, {"node-a", true}, {"relay", true}, {"second-relay", true},
	} {
		require.NoError(t, f.register(a, r.id, r.relay))
	}
	for _, relay := range []string{"", "node-a", "relay", "second-relay"} {
		_, err := f.open(t, other, payload.SourceNodeId, payload.ProducerSessionId, relay)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
	}
	for _, route := range []struct{ source, relay string }{
		{"other", "relay"}, {"other", "node-a"}, {"relay", ""}, {"node-a", "absent"},
	} {
		_, err := f.open(t, b, route.source, payload.ProducerSessionId, route.relay)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
	}
	// Concurrent legitimate paths may replay the same event identity.
	for _, relay := range []string{"", "node-a", "relay", "second-relay"} {
		stream, err := f.open(t, b, payload.SourceNodeId, payload.ProducerSessionId, relay)
		require.NoError(t, err)
		sendRegisteredEvent(t, stream, payload)
	}
	f.p.eventIngress.mu.Lock()
	defer f.p.eventIngress.mu.Unlock()
	require.Len(t, f.p.eventIngress.sessions, 1)
	require.Equal(t, ingressSession{batch: 1, event: 1}, f.p.eventIngress.sessions[ingressKey(payload.SourceNodeId, payload.ProducerSessionId)])
}

// Block the actual WAL sync while a matching re-registration is in flight.
type eventRegistrationSyncBarrier struct {
	eventWALFile
	syncStarted chan struct{}
	release     chan struct{}
	once        sync.Once
}

func (b *eventRegistrationSyncBarrier) Sync() error {
	b.once.Do(func() { close(b.syncStarted); <-b.release })
	return b.eventWALFile.Sync()
}

func TestOrdinaryEventRegistrationSurvivesThroughWALSync(t *testing.T) {
	for _, role := range []string{"hunter", "relay"} {
		t.Run(role, func(t *testing.T) {
			relay := role == "relay"
			var replacing atomic.Bool
			started := make(chan struct{}, 1)
			interceptor := grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
				if replacing.Load() && (info.FullMethod == management.ManagementService_RegisterHunter_FullMethodName || info.FullMethod == management.ManagementService_RegisterProcessor_FullMethodName) {
					started <- struct{}{}
				}
				return handler(ctx, req)
			})
			f := newEventRegistrationFixture(t, true, interceptor)
			pair, _, _ := f.pki.identity(t, "shared")
			conn := f.dial(t, pair)
			id, relayID := "node-a", ""
			if relay {
				id, relayID = "relay", "relay"
			}
			require.NoError(t, f.register(conn, id, relay))
			first := ingressBatch(t, 1, 1)
			stream, err := f.open(t, conn, first.SourceNodeId, first.ProducerSessionId, relayID)
			require.NoError(t, err)
			w := f.p.eventIngress.wal
			w.mu.Lock()
			barrier := &eventRegistrationSyncBarrier{eventWALFile: w.file, syncStarted: make(chan struct{}), release: make(chan struct{})}
			w.file = barrier
			w.mu.Unlock()
			release := sync.OnceFunc(func() { close(barrier.release) })
			t.Cleanup(release)
			require.NoError(t, stream.Send(&eventsv1.EventIngressMessage{Message: &eventsv1.EventIngressMessage_Batch{Batch: first}}))
			select {
			case <-barrier.syncStarted:
			case <-f.ctx.Done():
				t.Fatal("WAL did not reach sync")
			}
			replacing.Store(true)
			replaced := make(chan error, 1)
			go func() { replaced <- f.register(conn, id, relay) }()
			select {
			case <-started:
			case <-f.ctx.Done():
				t.Fatal("registration RPC did not reach the processor")
			}
			select {
			case err := <-replaced:
				t.Fatalf("registration completed while WAL sync was pending: %v", err)
			case <-time.After(20 * time.Millisecond):
			}
			release()
			ack, err := stream.Recv()
			require.NoError(t, err)
			require.EqualValues(t, 1, ack.GetCumulativeAckSequence())
			select {
			case err := <-replaced:
				require.NoError(t, err)
			case <-f.ctx.Done():
				t.Fatal("registration did not finish after WAL sync")
			}
			// A paused or idle sender receives retirement without sending again.
			ctrl, err := stream.Recv()
			require.Nil(t, ctrl)
			require.Equal(t, codes.Aborted, status.Code(err))
			fresh, err := f.open(t, conn, first.SourceNodeId, first.ProducerSessionId, relayID)
			require.NoError(t, err)
			w.mu.Lock()
			sizeAfterFirst := w.size
			w.mu.Unlock()
			sendRegisteredEvent(t, fresh, first)
			w.mu.Lock()
			sizeAfterReplay := w.size
			w.mu.Unlock()
			require.Equal(t, sizeAfterFirst, sizeAfterReplay)
			sendRegisteredEvent(t, fresh, ingressBatch(t, 2, 2))
		})
	}
}

// Pause the handler after the client receives ACCEPTED. The old registration's
// batch can now be queued on the wire while replacement finishes.
type eventAcceptedBarrier struct {
	grpc.ServerStream
	accepted chan struct{}
	release  chan struct{}
}

func (s *eventAcceptedBarrier) SendMsg(msg any) error {
	if err := s.ServerStream.SendMsg(msg); err != nil {
		return err
	}
	ctrl, ok := msg.(*eventsv1.EventIngressControl)
	if ok && ctrl.GetKind() == eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED {
		close(s.accepted)
		select {
		case <-s.release:
		case <-s.Context().Done():
			return s.Context().Err()
		}
	}
	return nil
}

func TestOrdinaryEventStreamRefusesQueuedBatchAfterReplacement(t *testing.T) {
	accepted, proceed := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(proceed) })
	interceptor := grpc.StreamInterceptor(func(srv any, s grpc.ServerStream, info *grpc.StreamServerInfo, next grpc.StreamHandler) error {
		if info.FullMethod != eventsv1.EventService_StreamEvents_FullMethodName {
			return next(srv, s)
		}
		return next(srv, &eventAcceptedBarrier{s, accepted, proceed})
	})
	f := newEventRegistrationFixture(t, true, interceptor)
	t.Cleanup(resume)
	pair, _, _ := f.pki.identity(t, "shared")
	conn := f.dial(t, pair)
	batch := ingressBatch(t, 1, 1)
	require.NoError(t, f.register(conn, batch.SourceNodeId, false))
	w := f.p.eventIngress.wal
	w.mu.Lock()
	start := w.size
	w.mu.Unlock()
	stream, err := f.open(t, conn, batch.SourceNodeId, batch.ProducerSessionId, "")
	require.NoError(t, err)
	select {
	case <-accepted:
	case <-f.ctx.Done():
		t.Fatal("stream did not reach ACCEPTED")
	}
	require.NoError(t, stream.Send(&eventsv1.EventIngressMessage{Message: &eventsv1.EventIngressMessage_Batch{Batch: batch}}))
	require.NoError(t, f.register(conn, batch.SourceNodeId, false))
	resume()
	ctrl, err := stream.Recv()
	require.Nil(t, ctrl)
	require.Equal(t, codes.Aborted, status.Code(err))
	f.p.eventIngress.mu.Lock()
	defer f.p.eventIngress.mu.Unlock()
	require.Empty(t, f.p.eventIngress.sessions)
	w.mu.Lock()
	defer w.mu.Unlock()
	require.Equal(t, start, w.size)
}

func TestOrdinaryEventDelayedOpenRequiresCurrentNegotiatedGeneration(t *testing.T) {
	for _, tc := range []struct {
		name, relayID string
		reliable      bool
	}{
		{"direct memory", "", false}, {"direct WAL", "", true}, {"relay memory", "relay", false}, {"relay WAL", "relay", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEventRegistrationFixture(t, tc.reliable)
			pair, _, _ := f.pki.identity(t, "shared")
			conn := f.dial(t, pair)
			batch := ingressBatch(t, 1, 1)
			id := tc.relayID
			if id == "" {
				id = batch.SourceNodeId
			}
			register := func(version uint32) []byte {
				generation, err := f.registerVersion(conn, id, tc.relayID != "", version)
				require.NoError(t, err)
				if version == 0 {
					require.Empty(t, generation)
				} else {
					require.Len(t, generation, eventregistration.GenerationSize)
				}
				return generation
			}
			open := func(generation []byte) (eventsv1.EventService_StreamEventsClient, error) {
				return f.openWithGeneration(t, conn, batch.SourceNodeId, batch.ProducerSessionId, tc.relayID, generation)
			}
			old := register(eventregistration.Version)
			current := register(eventregistration.Version)
			require.NotEqual(t, old, current)
			for _, generation := range [][]byte{nil, old} {
				_, err := open(generation)
				require.Equal(t, codes.Aborted, status.Code(err))
			}
			stream, err := open(current)
			require.NoError(t, err)
			sendRegisteredEvent(t, stream, batch)
			register(0)
			_, err = open(current)
			require.Equal(t, codes.Aborted, status.Code(err))
			legacy, err := open(nil)
			require.NoError(t, err)
			sendRegisteredEvent(t, legacy, ingressBatch(t, 2, 2))

			// A delayed versioned Open is also retryable after a switch to
			// packet mode or removal. A legacy Open has no registration proof.
			last := register(eventregistration.Version)
			client := management.NewManagementServiceClient(conn)
			if tc.relayID == "" {
				response, err := client.RegisterHunter(f.ctx, &management.HunterRegistration{HunterId: id})
				require.NoError(t, err)
				require.True(t, response.GetAccepted())
			} else {
				response, err := client.RegisterProcessor(f.ctx, &management.ProcessorRegistration{ProcessorId: id, ListenAddress: "127.0.0.1:1"})
				require.NoError(t, err)
				require.True(t, response.GetAccepted())
			}
			checkUnavailable := func() {
				t.Helper()
				_, err := open(last)
				require.Equal(t, codes.Aborted, status.Code(err))
				_, err = open(nil)
				require.Equal(t, codes.PermissionDenied, status.Code(err))
			}
			checkUnavailable()
			if tc.relayID == "" {
				f.p.hunterManager.UpdateHeartbeat(id, time.Now().UnixNano(), management.HunterStatus_STATUS_ERROR, nil)
				require.Equal(t, []string{id}, f.p.hunterManager.RemoveStale(0))
			} else {
				f.p.downstreamManager.Unregister(id)
			}
			checkUnavailable()

		})
	}
}
