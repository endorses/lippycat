//go:build hunter || all

package connection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type eventAccessService struct {
	eventsv1.EventServiceClient
	open func(context.Context) (eventsv1.EventService_StreamEventsClient, error)
}

func (s eventAccessService) StreamEvents(ctx context.Context, _ ...grpc.CallOption) (eventsv1.EventService_StreamEventsClient, error) {
	return s.open(ctx)
}

type eventAccessStream struct {
	grpc.ClientStream
	ctx        context.Context
	headers    metadata.MD
	headerErr  error
	denial     error
	denialGate <-chan struct{}
	calls      atomic.Int32
	batches    chan *eventsv1.ProtocolEventBatch
}

func (s *eventAccessStream) Header() (metadata.MD, error) { return s.headers, s.headerErr }
func (s *eventAccessStream) Context() context.Context     { return s.ctx }
func (s *eventAccessStream) Send(message *eventsv1.EventIngressMessage) error {
	if batch := message.GetBatch(); batch != nil {
		s.batches <- batch
	}
	return nil
}
func (s *eventAccessStream) Recv() (*eventsv1.EventIngressControl, error) {
	if s.calls.Add(1) == 1 {
		if s.denial != nil {
			if s.denialGate != nil {
				<-s.denialGate
			}
			return nil, s.denial
		}
		return &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}, nil
	}
	<-s.ctx.Done()
	return nil, s.ctx.Err()
}

func eventAccessFixture(t *testing.T) (*Manager, *eventforwarding.Client, *eventspool.Spool, *eventAccessStream) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(server.Close)
	response, err := server.Client().Get(server.URL)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.NotEmpty(t, response.TLS.VerifiedChains)
	sum := sha256.Sum256(response.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	binding := eventdest.Binding{DestinationID: "receiver", AuthoritySPKIFingerprint: hex.EncodeToString(sum[:])}
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir(), DestinationID: binding.DestinationID, AuthoritySPKIFingerprint: binding.AuthoritySPKIFingerprint})
	require.NoError(t, err)
	policy := eventspool.SessionPolicy{Version: 2, SourceNodeID: "hunter", ProducerSessionID: "capture-session", DestinationID: binding.DestinationID, AuthoritySPKIFingerprint: binding.AuthoritySPKIFingerprint, DeliveryProfile: "reliable", SemanticRevision: 1}
	require.NoError(t, spool.BindSessionPolicy(policy))
	client, err := eventforwarding.New(eventforwarding.Config{SourceNodeID: policy.SourceNodeID, ProducerSessionID: policy.ProducerSessionID, Destination: binding, EventKinds: []eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_DNS}, SemanticProfileRevision: 1}, spool)
	require.NoError(t, err)
	manager := New(Config{HunterID: policy.SourceNodeID}, nil, nil, nil, nil, nil)
	manager.ctx, manager.cancel = context.WithCancel(t.Context())
	manager.connCtx, manager.connCancel = context.WithCancel(manager.ctx)
	manager.generation.Store(1)
	manager.candidateKinds = []eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_DNS}
	manager.SetEventForwarder(client)
	headers, err := eventdest.ResponseHeaders(binding.DestinationID)
	require.NoError(t, err)
	stream := &eventAccessStream{headers: headers, batches: make(chan *eventsv1.ProtocolEventBatch, 8)}
	manager.eventClient = eventAccessService{open: func(ctx context.Context) (eventsv1.EventService_StreamEventsClient, error) {
		stream.ctx = peer.NewContext(ctx, &peer.Peer{AuthInfo: credentials.TLSInfo{State: *response.TLS}})
		return stream, nil
	}}
	t.Cleanup(func() {
		manager.connCancel()
		manager.cancel()
		manager.sourceWg.Wait()
		require.NoError(t, spool.Close())
	})
	return manager, client, spool, stream
}

func TestEventAccessPreparationAndAcceptedHookRespectSetupBarrier(t *testing.T) {
	manager, client, _, stream := eventAccessFixture(t)
	var prepared, accepted atomic.Bool
	manager.config.PrepareEventAccess = func(candidate *eventforwarding.Client) (EventAccessAttempt, error) {
		require.Same(t, client, candidate)
		prepared.Store(true)
		return EventAccessAttempt{Accepted: func() error { accepted.Store(true); return nil }}, nil
	}
	service := manager.eventClient
	manager.eventClient = eventAccessService{open: func(ctx context.Context) (eventsv1.EventService_StreamEventsClient, error) {
		require.True(t, prepared.Load(), "snapshot must precede stream authentication")
		return service.StreamEvents(ctx)
	}}
	_, err := client.Enqueue(&eventsv1.ProtocolEventBatch{SourceNodeId: "hunter", ProducerSessionId: "capture-session", BatchSequence: 1, SemanticProfileRevision: 1, Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: "hunter", ProducerSessionId: "capture-session", EventSequenceRanges: []*eventsv1.SequenceRange{{First: 1, Last: 1}}}}}})
	require.NoError(t, err)
	require.NoError(t, manager.startEventStreaming())
	require.False(t, accepted.Load())
	require.Empty(t, stream.batches)
	require.NoError(t, manager.eventSetupCommit())
	require.True(t, accepted.Load())
	select {
	case <-stream.batches:
	case <-time.After(3 * time.Second):
		t.Fatal("committed route did not send retained batch")
	}
}

func TestEventAccessAcceptedHookRejectsStaleProducerAndGeneration(t *testing.T) {
	for _, stale := range []string{"producer", "generation", "source_canceled"} {
		t.Run(stale, func(t *testing.T) {
			manager, _, _, _ := eventAccessFixture(t)
			var accepted atomic.Int32
			manager.config.PrepareEventAccess = func(*eventforwarding.Client) (EventAccessAttempt, error) {
				return EventAccessAttempt{Accepted: func() error { accepted.Add(1); return nil }}, nil
			}
			require.NoError(t, manager.startEventStreaming())
			switch stale {
			case "producer":
				manager.SetEventForwarder(testEventClient(t))
			case "generation":
				manager.generation.Add(1)
			case "source_canceled":
				manager.connCancel()
			}
			require.Error(t, manager.eventSetupCommit())
			require.Zero(t, accepted.Load())
		})
	}
}

func TestEventAccessRejectionSettlesBeforeSetupExit(t *testing.T) {
	for _, persistenceFailure := range []bool{false, true} {
		t.Run(map[bool]string{false: "committed", true: "persistence_failure"}[persistenceFailure], func(t *testing.T) {
			manager, _, _, stream := eventAccessFixture(t)
			denial := status.Error(codes.PermissionDenied, "access revoked")
			stream.denial = denial
			entered, release := make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			releaseHook := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(releaseHook)
			fault := errors.New("access checkpoint unavailable")
			var persisted atomic.Bool
			manager.config.PrepareEventAccess = func(*eventforwarding.Client) (EventAccessAttempt, error) {
				return EventAccessAttempt{Rejected: func(reason destinationaccess.Reason) error {
					require.Equal(t, destinationaccess.ReasonPermissionDenied, reason)
					require.NoError(t, manager.connCtx.Err(), "persist before retiring connection generation")
					require.ErrorIs(t, stream.ctx.Err(), context.Canceled, "rejected payload RPC is already joined")
					close(entered)
					<-release
					persisted.Store(true)
					if persistenceFailure {
						return fault
					}
					return nil
				}}, nil
			}
			terminal := make(chan error, 1)
			manager.config.OnTerminalError = func(err error) {
				require.True(t, persisted.Load())
				require.True(t, manager.eventForwarderMu.TryLock(), "terminal callback must run outside producer lock")
				manager.eventForwarderMu.Unlock()
				require.True(t, manager.reconnectMu.TryLock(), "terminal callback must run outside generation lock")
				manager.reconnectMu.Unlock()
				terminal <- err
			}
			done := make(chan error, 1)
			go func() { done <- manager.startEventStreaming() }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("authenticated rejection did not reach persistence hook")
			}
			select {
			case err := <-done:
				t.Fatalf("setup escaped uncommitted rejection: %v", err)
			default:
			}
			releaseHook()
			select {
			case err := <-done:
				require.Error(t, err)
			case <-time.After(3 * time.Second):
				t.Fatal("settled rejection did not release setup")
			}
			if persistenceFailure {
				select {
				case err := <-terminal:
					require.ErrorIs(t, err, fault)
				case <-time.After(3 * time.Second):
					t.Fatal("persistence fault was not terminal")
				}
			} else {
				require.Empty(t, terminal)
			}
		})
	}
}

func TestEventAccessUnverifiedRejectionDoesNotPersistBlock(t *testing.T) {
	manager, _, _, stream := eventAccessFixture(t)
	stream.headerErr = status.Error(codes.Unauthenticated, "unverified peer")
	var rejected atomic.Int32
	manager.config.PrepareEventAccess = func(*eventforwarding.Client) (EventAccessAttempt, error) {
		return EventAccessAttempt{Rejected: func(destinationaccess.Reason) error { rejected.Add(1); return nil }}, nil
	}
	require.Error(t, manager.startEventStreaming())
	manager.sourceWg.Wait()
	require.Zero(t, rejected.Load())
}

func TestEventAccessLocalHookStatusCannotBorrowStreamProof(t *testing.T) {
	manager, _, _, _ := eventAccessFixture(t)
	fault := status.Error(codes.PermissionDenied, "local checkpoint denied")
	var rejected atomic.Int32
	terminal := make(chan error, 1)
	manager.config.OnTerminalError = func(err error) { terminal <- err }
	manager.config.PrepareEventAccess = func(*eventforwarding.Client) (EventAccessAttempt, error) {
		return EventAccessAttempt{Accepted: func() error { return fault }, Rejected: func(destinationaccess.Reason) error { rejected.Add(1); return nil }}, nil
	}
	require.NoError(t, manager.startEventStreaming())
	require.Error(t, manager.eventSetupCommit())
	manager.sourceWg.Wait()
	require.Zero(t, rejected.Load())
	select {
	case err := <-terminal:
		require.ErrorIs(t, err, fault)
	case <-time.After(3 * time.Second):
		t.Fatal("accepted hook persistence failure was not terminal")
	}
}

func TestEventAccessSessionPolicySnapshotRejectsReplacedStoreProducer(t *testing.T) {
	_, client, spool, _ := eventAccessFixture(t)
	policy, ok := client.SessionPolicySnapshot()
	require.True(t, ok)
	policy.ProducerSessionID = "replacement-session"
	require.NoError(t, spool.ResetSession(policy))
	_, ok = client.SessionPolicySnapshot()
	require.False(t, ok)
}

func TestEventAccessStaleRejectionCannotMutateSuccessor(t *testing.T) {
	for _, stale := range []string{"producer", "generation", "source_canceled"} {
		t.Run(stale, func(t *testing.T) {
			manager, _, _, stream := eventAccessFixture(t)
			stream.denial = status.Error(codes.PermissionDenied, "old peer rejection")
			release := make(chan struct{})
			var once sync.Once
			releaseStatus := func() { once.Do(func() { close(release) }) }
			t.Cleanup(releaseStatus)
			stream.denialGate = release
			opened := make(chan struct{})
			service := manager.eventClient
			manager.eventClient = eventAccessService{open: func(ctx context.Context) (eventsv1.EventService_StreamEventsClient, error) {
				stream, err := service.StreamEvents(ctx)
				close(opened)
				return stream, err
			}}
			var rejected atomic.Int32
			manager.config.PrepareEventAccess = func(*eventforwarding.Client) (EventAccessAttempt, error) {
				return EventAccessAttempt{Rejected: func(destinationaccess.Reason) error { rejected.Add(1); return nil }}, nil
			}
			done := make(chan error, 1)
			go func() { done <- manager.startEventStreaming() }()
			select {
			case <-opened:
			case <-time.After(3 * time.Second):
				t.Fatal("event stream did not capture old producer")
			}
			switch stale {
			case "producer":
				manager.SetEventForwarder(testEventClient(t))
			case "generation":
				manager.generation.Add(1)
			case "source_canceled":
				manager.connCancel()
			}
			releaseStatus()
			select {
			case err := <-done:
				require.Error(t, err)
			case <-time.After(3 * time.Second):
				t.Fatal("stale rejected stream did not exit")
			}
			manager.sourceWg.Wait()
			require.Zero(t, rejected.Load())
		})
	}
}

func TestEventAccessPreparationFaultPrecedesStreamCreation(t *testing.T) {
	manager, _, _, _ := eventAccessFixture(t)
	fault := errors.New("cannot recover destination access")
	manager.config.PrepareEventAccess = func(*eventforwarding.Client) (EventAccessAttempt, error) { return EventAccessAttempt{}, fault }
	var opens atomic.Int32
	manager.eventClient = eventAccessService{open: func(context.Context) (eventsv1.EventService_StreamEventsClient, error) {
		opens.Add(1)
		return nil, errors.New("unexpected stream creation")
	}}
	terminal := make(chan error, 1)
	manager.config.OnTerminalError = func(err error) {
		require.True(t, manager.eventForwarderMu.TryLock())
		manager.eventForwarderMu.Unlock()
		require.True(t, manager.reconnectMu.TryLock())
		manager.reconnectMu.Unlock()
		terminal <- err
	}
	require.ErrorIs(t, manager.startEventStreaming(), fault)
	require.Zero(t, opens.Load())
	select {
	case err := <-terminal:
		require.ErrorIs(t, err, fault)
	default:
		t.Fatal("preparation fault was not latched")
	}
}
