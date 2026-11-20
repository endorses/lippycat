package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// intentEventService exercises authentication through actual mTLS and receiver
// metadata. Neither a fabricated stream nor a locally asserted proof is used.
type intentEventService struct {
	*destinationEventService
	opened              chan *eventsv1.EventIngressOpen
	accepted            chan struct{}
	acceptGate          <-chan struct{}
	rejectBeforeHeaders codes.Code
	rejectOpen          codes.Code
	rejectOpenOnce      bool
	openCount           atomic.Uint64
}

func (s *intentEventService) StreamEvents(stream eventsv1.EventService_StreamEventsServer) error {
	if err := eventdest.ValidateRequest(stream.Context(), s.destination); err != nil {
		return err
	}
	if s.rejectBeforeHeaders != codes.OK {
		return status.Error(s.rejectBeforeHeaders, "unproven receiver rejection")
	}
	if err := stream.SendHeader(s.headers); err != nil {
		return err
	}
	for {
		message, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if open := message.GetOpen(); open != nil {
			s.opened <- proto.Clone(open).(*eventsv1.EventIngressOpen)
			if s.acceptGate != nil {
				select {
				case <-s.acceptGate:
				case <-stream.Context().Done():
					return stream.Context().Err()
				}
			}
			if s.rejectOpen != codes.OK && (!s.rejectOpenOnce || s.openCount.Add(1) == 1) {
				return status.Error(s.rejectOpen, "authenticated receiver rejection")
			}
			if err := stream.Send(&eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}); err != nil {
				return err
			}
			s.accepted <- struct{}{}
		} else {
			s.messages <- proto.Clone(message).(*eventsv1.EventIngressMessage)
		}
	}
}
func startIntentEventService(t *testing.T, config Config, service *intentEventService) string {
	t.Helper()
	certificate, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile)
	require.NoError(t, err)
	pem, err := os.ReadFile(config.TLSCAFile)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(pem))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})))
	management.RegisterManagementServiceServer(server, service)
	eventsv1.RegisterEventServiceServer(server, service)
	go func() {
		if err := server.Serve(listener); err != nil {
			t.Logf("intent receiver ended: %v", err)
		}
	}()
	t.Cleanup(server.Stop)
	return listener.Addr().String()
}
func newIntentFixture(t *testing.T) (*Manager, *intentEventService, EventRouterConfig) {
	t.Helper()
	config := eventDestinationConfig(t)
	service := &intentEventService{destinationEventService: newDestinationEventService(t, config.EventDestination), opened: make(chan *eventsv1.EventIngressOpen, 16), accepted: make(chan struct{}, 16)}
	config.Address = startIntentEventService(t, config, service)
	config.Failover.AttemptTimeout = 2 * time.Second
	manager := NewManager(config, nil)
	t.Cleanup(manager.Disconnect)
	return manager, service, EventRouterConfig{SpoolDirectory: filepath.Join(privateUpstreamSpoolRoot(t), "routes")}
}
func waitIntentOpen(t *testing.T, service *intentEventService) {
	t.Helper()
	select {
	case <-service.opened:
	case <-time.After(3 * time.Second):
		t.Fatal("authenticated producer Open did not arrive")
	}
}
func waitIntentAccepted(t *testing.T, service *intentEventService) {
	t.Helper()
	select {
	case <-service.accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("receiver did not accept producer Open")
	}
}
func assertIntentNoPayload(t *testing.T, service *intentEventService) {
	t.Helper()
	select {
	case message := <-service.messages:
		require.Empty(t, message.GetBatch().GetEvents(), "blocked destination handed off ordinary payload")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestDestinationIntentOmittedVersusExplicitEnabledAfterRealOpen(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(map[bool]string{false: "omitted", true: "explicit_enabled"}[explicit], func(t *testing.T) {
			manager, service, config := newIntentFixture(t)
			router, err := NewEventRouter(manager, config)
			require.NoError(t, err)
			const node, session = "intent-source", "30313233343536373839616263646566"
			require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, session, 1)))
			before := proto.Clone(router.routes[eventRouteKey{node, session}].spool.Batches()[0])
			require.NoError(t, router.BlockDestination(destinationaccess.ReasonOperatorBlock))
			blocked := router.DestinationAccessStatus().DestinationAccess
			require.NoError(t, router.Close(context.Background()))
			if explicit {
				config.DestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}
			}
			router, err = NewEventRouter(manager, config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
			require.NoError(t, manager.connectAndRegister())
			waitIntentOpen(t, service)
			waitIntentAccepted(t, service)
			if explicit {
				require.True(t, proto.Equal(before, nextDestinationBatch(t, service.destinationEventService)))
				require.Equal(t, destinationaccess.Enabled, router.DestinationAccessStatus().DestinationAccess.Mode)
			} else {
				assertIntentNoPayload(t, service)
				require.Equal(t, blocked, router.DestinationAccessStatus().DestinationAccess)
			}
		})
	}
}

func TestDestinationIntentExplicitBlockPrecedesFreshSender(t *testing.T) {
	manager, service, config := newIntentFixture(t)
	config.DestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	require.Equal(t, destinationaccess.Blocked, router.DestinationAccessStatus().DestinationAccess.Mode)
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS("blocked-intent", "30313233343536373839616263646566", 1)))
	require.NoError(t, manager.connectAndRegister())
	waitIntentOpen(t, service)
	waitIntentAccepted(t, service)
	assertIntentNoPayload(t, service)
	require.Equal(t, destinationaccess.ReasonOperatorBlock, router.DestinationAccessStatus().DestinationAccess.Reason)
}

func TestDestinationIntentDelayedOpenCannotClearNewerBlock(t *testing.T) {
	manager, service, config := newIntentFixture(t)
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS("stale-open", "30313233343536373839616263646566", 1)))
	require.NoError(t, router.BlockDestination(destinationaccess.ReasonOperatorBlock))
	require.NoError(t, router.Close(context.Background()))
	gate := make(chan struct{})
	service.acceptGate = gate
	config.DestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}
	router, err = NewEventRouter(manager, config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	require.NoError(t, manager.connectAndRegister())
	waitIntentOpen(t, service)
	require.NoError(t, router.BlockDestination(destinationaccess.ReasonPermissionDenied))
	newer := router.DestinationAccessStatus().DestinationAccess
	close(gate)
	waitIntentAccepted(t, service)
	assertIntentNoPayload(t, service)
	require.Equal(t, newer, router.DestinationAccessStatus().DestinationAccess)
}

func TestDestinationIntentOnlyAuthenticatedRejectionPersistsBlock(t *testing.T) {
	for _, code := range []codes.Code{codes.PermissionDenied, codes.Unauthenticated} {
		for _, proven := range []bool{false, true} {
			t.Run(code.String()+map[bool]string{false: "/preheaders", true: "/authenticated_open"}[proven], func(t *testing.T) {
				manager, service, config := newIntentFixture(t)
				if proven {
					service.rejectOpen = code
				} else {
					service.rejectBeforeHeaders = code
				}
				router, err := NewEventRouter(manager, config)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
				const node, session = "rejected-source", "30313233343536373839616263646566"
				require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, session, 1)))
				err = manager.connectAndRegister()
				if !proven {
					require.Error(t, err)
					require.Equal(t, destinationaccess.Enabled, router.DestinationAccessStatus().DestinationAccess.Mode)
					return
				}
				require.NoError(t, err)
				waitIntentOpen(t, service)
				require.Eventually(t, func() bool {
					return router.DestinationAccessStatus().DestinationAccess.Mode == destinationaccess.Blocked
				}, 3*time.Second, time.Millisecond)
				reason := destinationaccess.ReasonPermissionDenied
				if code == codes.Unauthenticated {
					reason = destinationaccess.ReasonAuthenticationRejected
				}
				require.Equal(t, reason, router.DestinationAccessStatus().DestinationAccess.Reason)
				// The shared owner covers a producer created after the rejection too.
				require.NoError(t, router.HandleEvent(t.Context(), routedDNS("another-source", "40414243444546474849616263646566", 1)))
				for _, route := range router.routes {
					for _, batch := range route.spool.Batches() {
						if batch.SourceNodeId == "another-source" {
							require.Empty(t, batch.Events)
						}
					}
				}
				require.NoError(t, router.Close(context.Background()))
				router, err = NewEventRouter(manager, config)
				require.NoError(t, err)
				require.Equal(t, destinationaccess.Blocked, router.DestinationAccessStatus().DestinationAccess.Mode)
				require.Equal(t, reason, router.DestinationAccessStatus().DestinationAccess.Reason)
			})
		}
	}
}

func TestDestinationIntentFreshExplicitEnabledCannotClearLaterRejection(t *testing.T) {
	manager, service, config := newIntentFixture(t)
	config.DestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}
	service.rejectOpen = codes.PermissionDenied
	service.rejectOpenOnce = true
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS("later-rejection", "30313233343536373839616263646566", 1)))
	require.NoError(t, manager.connectAndRegister())
	waitIntentOpen(t, service)
	require.Eventually(t, func() bool {
		return router.DestinationAccessStatus().DestinationAccess.Mode == destinationaccess.Blocked && !manager.IsConnected()
	}, 3*time.Second, time.Millisecond)
	blocked := router.DestinationAccessStatus().DestinationAccess
	require.NoError(t, manager.connectAndRegister())
	waitIntentOpen(t, service)
	waitIntentAccepted(t, service)
	assertIntentNoPayload(t, service)
	require.Equal(t, blocked, router.DestinationAccessStatus().DestinationAccess, "startup enabled intent cannot clear a rejection first observed later")
}

func TestDestinationIntentConnectedManagerRecoveryEnablesEveryLegacyChild(t *testing.T) {
	manager, service, config := newIntentFixture(t)
	config.Destination = manager.config.EventDestination
	config.DestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}
	const session = "30313233343536373839616263646566"
	template := &EventRouter{manager: manager, config: config}
	originals := make(map[string]*eventsv1.ProtocolEventBatch)
	for _, node := range []string{"legacy-a", "legacy-b"} {
		child, err := eventspool.Open(template.spoolConfig(filepath.Join(config.SpoolDirectory, identityPathPart(node), identityPathPart(session))))
		require.NoError(t, err)
		require.NoError(t, child.BindSessionPolicy(template.sessionPolicy(node, session)))
		batch, err := protoadapter.ToProtoBatch(node, session, 1, []events.Event{routedDNS(node, session, 1)}, nil, 1)
		require.NoError(t, err)
		result, err := child.Enqueue(batch)
		require.NoError(t, err)
		require.True(t, result.Stored)
		originals[node] = proto.Clone(child.Batches()[0]).(*eventsv1.ProtocolEventBatch)
		require.NoError(t, child.BlockDestination(destinationaccess.ReasonOperatorBlock))
		require.NoError(t, child.Close())
	}
	// A connected manager allows the first recovered sender to authenticate while
	// the constructor is still loading later children. Callback ownership must
	// wait for the complete route set before enabling shared admission.
	require.NoError(t, manager.connectAndRegister())
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	require.Len(t, router.routes, 2)
	for range originals {
		waitIntentOpen(t, service)
		waitIntentAccepted(t, service)
	}
	delivered := make(map[string]bool)
	for range originals {
		batch := nextDestinationBatch(t, service.destinationEventService)
		require.True(t, proto.Equal(originals[batch.SourceNodeId], batch))
		require.False(t, delivered[batch.SourceNodeId])
		delivered[batch.SourceNodeId] = true
	}
	require.Equal(t, destinationaccess.Enabled, router.DestinationAccessStatus().DestinationAccess.Mode)
	for key, route := range router.routes {
		require.Equal(t, destinationaccess.Enabled, route.spool.Status().DestinationAccess.Mode, key.nodeID)
	}
}

func TestDestinationIntentBlockedRetentionRunsWhileAuthenticatedOpenWaits(t *testing.T) {
	manager, service, config := newIntentFixture(t)
	config.MaxAge = time.Second
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	const node, session = "expiry-awaiting-open", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, session, 1)))
	routeDir := filepath.Join(config.SpoolDirectory, identityPathPart(node), identityPathPart(session))
	victims, err := filepath.Glob(filepath.Join(routeDir, "*.eventbatch"))
	require.NoError(t, err)
	require.Len(t, victims, 1)
	require.NoError(t, router.BlockDestination(destinationaccess.ReasonOperatorBlock))
	require.NoError(t, router.Close(context.Background()))
	gate := make(chan struct{})
	service.acceptGate = gate // The receiver authenticates but never accepts Open.
	router, err = NewEventRouter(manager, config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	require.NoError(t, manager.connectAndRegister())
	waitIntentOpen(t, service)
	route := router.routes[eventRouteKey{node, session}]
	require.NotNil(t, route)
	// No enqueue, successful Open or caller-driven maintenance occurs here. The
	// independent blocked-route owner must publish exact loss before cleanup.
	require.Eventually(t, func() bool {
		snapshot := route.spool.Status()
		return snapshot.PendingRecords == 0 && snapshot.PendingLosses == 1
	}, 4*time.Second, 5*time.Millisecond)
	require.Eventually(t, func() bool { _, err := os.Stat(victims[0]); return os.IsNotExist(err) }, time.Second, 5*time.Millisecond)
	require.Empty(t, route.spool.Batches())
	frontier, err := route.spool.OfferedThrough(node, session)
	require.NoError(t, err)
	require.Zero(t, frontier)
	require.Empty(t, service.messages)
	require.NoError(t, router.Flush(t.Context()))
	carriers := route.spool.Batches()
	require.Len(t, carriers, 1)
	require.Empty(t, carriers[0].Events)
	losses := carriers[0].Stats.Losses
	require.Len(t, losses, 1)
	require.Equal(t, uint64(1), losses[0].Count)
	require.Equal(t, []*eventsv1.SequenceRange{{First: 1, Last: 1}}, losses[0].EventSequenceRanges)
	closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	require.NoError(t, router.Close(closeCtx), "shutdown must cancel the waiting Open and join retention ownership")
	require.NoError(t, router.Close(closeCtx))
	// Recover the committed loss after all worker/stream handles have joined.
	recovered, err := eventspool.Open(eventspool.Config{Directory: routeDir, MaxAge: config.MaxAge, DestinationID: manager.config.EventDestination.DestinationID, AuthoritySPKIFingerprint: manager.config.EventDestination.AuthoritySPKIFingerprint})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, recovered.Close()) })
	after := recovered.Batches()
	require.Len(t, after, 1)
	require.True(t, proto.Equal(carriers[0], after[0]))
	require.NoFileExists(t, victims[0])
}
