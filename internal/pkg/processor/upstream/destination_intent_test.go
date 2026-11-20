package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

func explicitDestinationIntent(mode destinationaccess.Mode) destinationaccess.Intent {
	return destinationaccess.Intent{Mode: mode, Explicit: true}
}

func TestEventRouterDestinationIntentValidationPrecedesStorage(t *testing.T) {
	bound := boundEventManager(t)
	unbound := NewManager(Config{ForwardMode: "events"}, nil)
	t.Cleanup(unbound.Disconnect)
	for _, test := range []struct {
		name    string
		manager *Manager
		intent  destinationaccess.Intent
	}{
		{"unknown", bound, destinationaccess.Intent{Mode: "unknown", Explicit: true}},
		{"implicit_block", bound, destinationaccess.Intent{Mode: destinationaccess.Blocked}},
		{"empty_explicit", bound, destinationaccess.Intent{Explicit: true}},
		{"unbound_enable", unbound, explicitDestinationIntent(destinationaccess.Enabled)},
		{"unbound_block", unbound, explicitDestinationIntent(destinationaccess.Blocked)},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "uncreated")
			router, err := NewEventRouter(test.manager, EventRouterConfig{SpoolDirectory: path, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY, DestinationAccess: test.intent})
			require.Error(t, err)
			require.Nil(t, router)
			_, err = os.Stat(path)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestEventRouterExplicitBlockPersistsBeforeAnyProducer(t *testing.T) {
	manager := boundEventManager(t)
	config := EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "root"), DestinationAccess: explicitDestinationIntent(destinationaccess.Blocked)}
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	require.Empty(t, router.routes)
	blocked := router.DestinationAccessStatus().DestinationAccess
	require.Equal(t, destinationaccess.Blocked, blocked.Mode)
	require.Equal(t, destinationaccess.ReasonOperatorBlock, blocked.Reason)
	require.NoError(t, router.Close(t.Context()))
	config.DestinationAccess = destinationaccess.Intent{}
	router, err = NewEventRouter(manager, config)
	require.NoError(t, err)
	require.Equal(t, blocked, router.DestinationAccessStatus().DestinationAccess)
	require.Nil(t, router.enableTarget)
	require.NoError(t, router.Close(t.Context()))
	config.DestinationAccess = explicitDestinationIntent(destinationaccess.Enabled)
	router, err = NewEventRouter(manager, config)
	require.NoError(t, err)
	require.Equal(t, blocked, router.DestinationAccessStatus().DestinationAccess, "local intent alone is not authentication")
	require.Equal(t, &blocked, router.enableTarget)
	require.NoError(t, router.Close(t.Context()))
	config.DestinationAccess = explicitDestinationIntent(destinationaccess.Blocked)
	router, err = NewEventRouter(manager, config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	require.NotEqual(t, blocked.Generation, router.DestinationAccessStatus().DestinationAccess.Generation, "another local block invalidates earlier authentication")
}

func TestEventRouterAcceptedOpenCannotRenewEnableIntent(t *testing.T) {
	for _, initiallyBlocked := range []bool{false, true} {
		t.Run(map[bool]string{false: "initially_enabled", true: "initially_blocked"}[initiallyBlocked], func(t *testing.T) {
			manager := boundEventManager(t)
			config := EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "root")}
			if initiallyBlocked {
				config.DestinationAccess = explicitDestinationIntent(destinationaccess.Blocked)
				prior, err := NewEventRouter(manager, config)
				require.NoError(t, err)
				require.NoError(t, prior.Close(t.Context()))
			}
			config.DestinationAccess = explicitDestinationIntent(destinationaccess.Enabled)
			router, err := NewEventRouter(manager, config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
			generationCtx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			generation := &connection{ctx: generationCtx, cancel: cancel}
			generation.accepting.Store(true)
			manager.mu.Lock()
			manager.generation = generation
			manager.mu.Unlock()
			initial := router.DestinationAccessStatus().DestinationAccess
			require.NoError(t, router.enableAfterAcceptedOpen(t.Context(), generation, initial))
			require.Equal(t, destinationaccess.Enabled, router.DestinationAccessStatus().DestinationAccess.Mode)
			require.NoError(t, router.enableAfterAcceptedOpen(t.Context(), generation, initial), "another route's success is harmless")
			require.NoError(t, router.BlockDestination(destinationaccess.ReasonAuthenticationRejected))
			newBlock := router.DestinationAccessStatus().DestinationAccess
			require.NoError(t, router.enableAfterAcceptedOpen(t.Context(), generation, newBlock), "a reconnect cannot renew old local intent")
			require.NoError(t, router.enableAfterAcceptedOpen(t.Context(), generation, initial), "a delayed accepted Open cannot clear a newer block")
			require.Equal(t, newBlock, router.DestinationAccessStatus().DestinationAccess)
		})
	}
}

func TestEventRouterAcceptedOpenFencesCanceledAndRetiredGeneration(t *testing.T) {
	manager := boundEventManager(t)
	config := EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "root"), DestinationAccess: explicitDestinationIntent(destinationaccess.Blocked)}
	prior, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	require.NoError(t, prior.Close(t.Context()))
	config.DestinationAccess = explicitDestinationIntent(destinationaccess.Enabled)
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	expected := router.DestinationAccessStatus().DestinationAccess
	ctx, cancel := context.WithCancel(t.Context())
	generation := &connection{ctx: ctx, cancel: cancel}
	generation.accepting.Store(true)
	manager.mu.Lock()
	manager.generation = generation
	manager.mu.Unlock()
	canceled, cancelRequest := context.WithCancel(t.Context())
	cancelRequest()
	require.ErrorIs(t, router.enableAfterAcceptedOpen(canceled, generation, expected), context.Canceled)
	otherCtx, otherCancel := context.WithCancel(t.Context())
	defer otherCancel()
	require.ErrorIs(t, router.enableAfterAcceptedOpen(t.Context(), &connection{ctx: otherCtx, cancel: otherCancel}, expected), context.Canceled)
	cancel()
	require.ErrorIs(t, router.enableAfterAcceptedOpen(t.Context(), generation, expected), context.Canceled)
	require.Equal(t, expected, router.DestinationAccessStatus().DestinationAccess)
}

func TestEventRouterRawStatusCannotPersistDestinationBlock(t *testing.T) {
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "root")})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	before := router.DestinationAccessStatus()
	for _, code := range []codes.Code{codes.PermissionDenied, codes.Unauthenticated, codes.Unavailable, codes.Canceled} {
		original := status.Error(code, "untrusted status")
		require.Equal(t, original, router.persistAuthenticatedRejection(t.Context(), nil, original))
		require.Equal(t, before, router.DestinationAccessStatus())
	}
}

type destinationIntentStream struct {
	ctx     context.Context
	headers metadata.MD
	send    func(*eventsv1.EventIngressMessage) error
	receive func() (*eventsv1.EventIngressControl, error)
}

func (s *destinationIntentStream) Header() (metadata.MD, error) { return s.headers, nil }
func (s *destinationIntentStream) Context() context.Context     { return s.ctx }
func (s *destinationIntentStream) Send(message *eventsv1.EventIngressMessage) error {
	return s.send(message)
}
func (s *destinationIntentStream) Recv() (*eventsv1.EventIngressControl, error) { return s.receive() }

func runtimeIntentClient(t *testing.T, router *EventRouter, node, session string) *eventforwarding.Client {
	t.Helper()
	spool, err := eventspool.Open(router.spoolConfig(t.TempDir()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	require.NoError(t, spool.BindSessionPolicy(router.sessionPolicy(node, session)))
	client, err := eventforwarding.New(eventforwarding.Config{SourceNodeID: node, ProducerSessionID: session, EventKinds: []eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_DNS}, SemanticProfileRevision: 1, Destination: router.config.Destination, SharedDestinationAccess: router.destination}, spool)
	require.NoError(t, err)
	return client
}

func TestEventRouterAuthenticatedRejectionCancelsBlockedSiblingSend(t *testing.T) {
	config := eventDestinationConfig(t)
	service := newDestinationEventService(t, config.EventDestination)
	address := startDestinationEventService(t, config, service)
	certificate, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile)
	require.NoError(t, err)
	certificatePEM, err := os.ReadFile(config.TLSCAFile)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(certificatePEM))
	transport, err := tls.Dial("tcp", address, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, RootCAs: roots})
	require.NoError(t, err)
	verified := transport.ConnectionState()
	require.NotEmpty(t, verified.VerifiedChains)
	require.NoError(t, transport.Close())
	manager := NewManager(config, nil)
	t.Cleanup(manager.Disconnect)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "root")})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	generationCtx, cancelGeneration := context.WithCancel(t.Context())
	t.Cleanup(cancelGeneration)
	generation := &connection{ctx: generationCtx, cancel: cancelGeneration}
	generation.accepting.Store(true)
	manager.mu.Lock()
	manager.generation = generation
	manager.mu.Unlock()
	peerContext := peer.NewContext(generationCtx, &peer.Peer{AuthInfo: credentials.TLSInfo{State: verified}})
	headers, err := eventdest.ResponseHeaders(config.EventDestination.DestinationID)
	require.NoError(t, err)
	const heldNode, heldSession = "held", "30313233343536373839616263646566"
	heldClient := runtimeIntentClient(t, router, heldNode, heldSession)
	batch, err := protoadapter.ToProtoBatch(heldNode, heldSession, 1, []events.Event{routedDNS(heldNode, heldSession, 1)}, nil, 1)
	require.NoError(t, err)
	_, err = heldClient.Enqueue(batch)
	require.NoError(t, err)
	heldCtx, cancelHeld := context.WithCancel(peerContext)
	defer cancelHeld()
	controls := make(chan *eventsv1.EventIngressControl, 1)
	controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}
	sendEntered := make(chan struct{})
	heldStream := &destinationIntentStream{ctx: heldCtx, headers: headers}
	heldStream.send = func(message *eventsv1.EventIngressMessage) error {
		if message.GetBatch() != nil {
			close(sendEntered)
			<-heldCtx.Done()
			return heldCtx.Err()
		}
		return nil
	}
	heldStream.receive = func() (*eventsv1.EventIngressControl, error) {
		select {
		case control := <-controls:
			return control, nil
		case <-heldCtx.Done():
			return nil, heldCtx.Err()
		}
	}
	heldDone := make(chan error, 1)
	go func() { heldDone <- heldClient.Serve(heldCtx, heldStream, cancelHeld) }()
	select {
	case <-sendEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("sibling payload did not reach Send")
	}
	// Obtain the sealed rejection through the actual bound forwarding path;
	// a raw status.Error cannot authorize the router's durable transition.
	rejectClient := runtimeIntentClient(t, router, "rejected", "31313233343536373839616263646566")
	rejectCtx, cancelReject := context.WithCancel(peerContext)
	rejectStream := &destinationIntentStream{ctx: rejectCtx, headers: headers, send: func(*eventsv1.EventIngressMessage) error { return nil }, receive: func() (*eventsv1.EventIngressControl, error) {
		return nil, status.Error(codes.PermissionDenied, "permission revoked")
	}}
	rejection := rejectClient.Serve(rejectCtx, rejectStream, cancelReject)
	reason, proven := eventforwarding.AuthenticatedRejectionReason(rejection)
	require.True(t, proven)
	require.Equal(t, destinationaccess.ReasonPermissionDenied, reason)
	finished := make(chan error, 1)
	go func() { finished <- router.persistAuthenticatedRejection(t.Context(), generation, rejection) }()
	select {
	case err := <-finished:
		require.ErrorIs(t, err, rejection)
	case <-time.After(3 * time.Second):
		t.Fatal("rejection did not retire the generation and settle its block")
	}
	select {
	case err := <-heldDone:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("sibling Send did not stop after rejection")
	}
	require.Equal(t, destinationaccess.Blocked, router.DestinationAccessStatus().DestinationAccess.Mode)
	require.Equal(t, destinationaccess.ReasonPermissionDenied, router.DestinationAccessStatus().DestinationAccess.Reason)
	require.ErrorIs(t, generationCtx.Err(), context.Canceled)
	require.False(t, generation.accepting.Load())
	manager.reconnectMu.Lock()
	reconnecting := manager.reconnecting
	manager.reconnectMu.Unlock()
	require.True(t, reconnecting, "reconnect is requested only after the block attempt")
}
