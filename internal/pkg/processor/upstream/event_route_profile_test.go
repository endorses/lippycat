package upstream

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// Delay returning a stream for one registration until a replacement has
// selected its admission profile. The old peer can still answer its Open.
type delayedProfileService struct {
	eventsv1.EventServiceClient
	entered chan context.Context
	release chan struct{}
	opened  chan *eventsv1.EventIngressOpen
}

func (s *delayedProfileService) StreamEvents(ctx context.Context, _ ...grpc.CallOption) (eventsv1.EventService_StreamEventsClient, error) {
	s.entered <- ctx
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.release:
		return &delayedProfileStream{ctx: ctx, opened: s.opened}, nil
	}
}

type delayedProfileStream struct {
	eventsv1.EventService_StreamEventsClient
	ctx      context.Context
	opened   chan *eventsv1.EventIngressOpen
	accepted bool
}

func (s *delayedProfileStream) Send(message *eventsv1.EventIngressMessage) error {
	if open := message.GetOpen(); open != nil {
		s.opened <- open
		return nil
	}
	return errors.New("retired peer received payload")
}

func (s *delayedProfileStream) Recv() (*eventsv1.EventIngressControl, error) {
	if s.accepted {
		<-s.ctx.Done()
		return nil, s.ctx.Err()
	}
	s.accepted = true
	return &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY}, nil
}

func TestDelayedUpstreamOpenCannotChangeReplacementEventAdmission(t *testing.T) {
	baseline := []eventsv1.EventKind{1, 2, 3, 4, 5, 6, 7}
	withNTP := append(append([]eventsv1.EventKind(nil), baseline...), eventsv1.EventKind_EVENT_KIND_NTP)
	for _, tc := range []struct {
		name        string
		old, active []eventsv1.EventKind
		wantNTP     bool
	}{
		{"replacement accepts NTP", baseline, withNTP, true},
		{"replacement omits NTP", withNTP, baseline, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			manager := NewManager(Config{ForwardMode: "events"}, nil)
			t.Cleanup(manager.Disconnect)
			router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: privateUpstreamSpoolRoot(t), Profile: eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
			service := &delayedProfileService{entered: make(chan context.Context, 1), release: make(chan struct{}), opened: make(chan *eventsv1.EventIngressOpen, 1)}
			oldCtx, cancelOld := context.WithCancel(ctx)
			defer cancelOld()
			old := &connection{ctx: oldCtx, cancel: cancelOld}
			old.accepting.Store(true)
			manager.mu.Lock()
			manager.generation, manager.eventClient, manager.acceptedEventKinds = old, service, tc.old
			manager.mu.Unlock()
			const node, session = "node", "30313233343536373839616263646566"
			require.NoError(t, router.HandleEvent(ctx, routedDNS(node, session, 1)))
			var attempt context.Context
			select {
			case attempt = <-service.entered:
			case <-ctx.Done():
				t.Fatal("old registration did not start its stream")
			}

			// Keep the old attempt alive to exercise the registration fence even
			// when transport cancellation has not reached the caller yet.
			newCtx, cancelNew := context.WithCancel(ctx)
			defer cancelNew()
			replacement := &connection{ctx: newCtx, cancel: cancelNew}
			replacement.accepting.Store(true)
			newService := &delayedProfileService{entered: make(chan context.Context, 1), release: make(chan struct{})}
			manager.eventProfileMu.Lock()
			manager.mu.Lock()
			manager.generation, manager.eventClient, manager.acceptedEventKinds = replacement, newService, tc.active
			manager.mu.Unlock()
			manager.eventProfileMu.Unlock()
			route := router.routes[eventRouteKey{node, session}]
			policySelected, continueAdmission := make(chan struct{}), make(chan struct{})
			releaseAdmission := sync.OnceFunc(func() { close(continueAdmission) })
			defer releaseAdmission()
			route.beforeHandle = func() {
				close(policySelected)
				<-continueAdmission
			}
			ntp := events.NewNTPEvent(routedDNS(node, session, 2).Envelope())
			ntp.Version, ntp.Mode, ntp.Association = 4, 3, events.AssociationRequest
			handled := make(chan error, 1)
			go func() { handled <- router.HandleEvent(ctx, ntp) }()
			select {
			case <-policySelected:
			case <-ctx.Done():
				t.Fatal("replacement policy did not reach event admission")
			}
			close(service.release)
			select {
			case open := <-service.opened:
				require.Equal(t, tc.old, open.GetEventKinds())
			case <-ctx.Done():
				t.Fatal("old registration did not send its Open")
			}
			releaseAdmission()
			require.NoError(t, <-handled)
			select {
			case <-attempt.Done():
			case <-ctx.Done():
				t.Fatal("superseded Open was not rejected")
			}
			require.NoError(t, router.Flush(ctx))
			offered, err := route.spool.OfferedThrough(node, session)
			require.NoError(t, err)
			require.Zero(t, offered, "a superseded Open cannot offer retained work")
			batches := route.spool.Batches()
			require.Len(t, batches, 2)
			require.NotNil(t, batches[0].Events[0].GetDns())
			if tc.wantNTP {
				require.Len(t, batches[1].Events, 1)
				require.NotNil(t, batches[1].Events[0].GetNtp())
				require.Zero(t, router.Losses().UnsupportedKind)
				return
			}
			require.Empty(t, batches[1].Events)
			losses := batches[1].GetStats().GetLosses()
			require.Len(t, losses, 1)
			require.Equal(t, eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT, losses[0].GetKind())
			require.EqualValues(t, 2, losses[0].GetEventSequenceRanges()[0].GetFirst())
			require.EqualValues(t, 2, losses[0].GetEventSequenceRanges()[0].GetLast())
			require.EqualValues(t, 1, router.Losses().UnsupportedKind)
		})
	}
}

func TestUpstreamRegistrationWaitsForDurableEventAdmission(t *testing.T) {
	config := eventDestinationConfig(t)
	service := newDestinationEventService(t, config.EventDestination)
	config.Address = startDestinationEventService(t, config, service)
	config.Failover.AttemptTimeout = 5 * time.Second
	manager := NewManager(config, nil)
	t.Cleanup(manager.Disconnect)
	manager.acceptedEventKinds = append(manager.eventKinds(), eventsv1.EventKind_EVENT_KIND_NTP)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: privateUpstreamSpoolRoot(t)})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	const node, session = "source", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, session, 1)))
	route := router.routes[eventRouteKey{node, session}]
	selected, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	route.beforeHandle = func() { close(selected); <-release }
	ntp := events.NewNTPEvent(routedDNS(node, session, 2).Envelope())
	ntp.Version, ntp.Mode, ntp.Association = 4, 3, events.AssociationRequest
	handled := make(chan error, 1)
	go func() { handled <- router.HandleEvent(t.Context(), ntp) }()
	select {
	case <-selected:
	case <-time.After(time.Second):
		t.Fatal("event did not reach durable admission")
	}
	registered := make(chan error, 1)
	go func() { registered <- manager.connectAndRegister() }()
	require.Eventually(t, func() bool {
		if !manager.eventProfileMu.TryRLock() {
			return true // The real registration is waiting to publish.
		}
		manager.eventProfileMu.RUnlock()
		return false
	}, 3*time.Second, time.Millisecond)
	require.False(t, manager.IsConnected())
	require.Contains(t, manager.eventKinds(), eventsv1.EventKind_EVENT_KIND_NTP)
	resume()
	require.NoError(t, <-handled)
	require.NoError(t, <-registered)
	require.NotContains(t, manager.eventKinds(), eventsv1.EventKind_EVENT_KIND_NTP)
	batches := route.spool.Batches()
	require.Len(t, batches, 2)
	require.NotNil(t, batches[1].Events[0].GetNtp())
	require.Zero(t, router.Losses().UnsupportedKind)
	require.Eventually(t, func() bool { return !manager.IsConnected() }, 3*time.Second, time.Millisecond)
	offered, err := route.spool.OfferedThrough(node, session)
	require.NoError(t, err)
	require.Zero(t, offered, "the narrower peer must leave incompatible retained payload in custody")
}

type heldPayloadAdmission struct {
	*destinationOwner
	entered, release chan struct{}
}

func (g *heldPayloadAdmission) WithPayloadAdmission(admit func() error) error {
	close(g.entered)
	<-g.release
	return g.destinationOwner.WithPayloadAdmission(admit)
}

func TestUpstreamGenerationCleanupJoinsEventAttemptAtCustodyGate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := NewManager(Config{ForwardMode: "events"}, nil)
		defer manager.Disconnect()
		const profile = eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY
		router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: privateUpstreamSpoolRoot(t), Profile: profile})
		require.NoError(t, err)
		defer func() { require.NoError(t, router.Close(context.Background())) }()
		const node, session = "node", "30313233343536373839616263646566"
		spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir()})
		require.NoError(t, err)
		defer func() { require.NoError(t, spool.Close()) }()
		batch, err := protoadapter.ToProtoBatch(node, session, 1, []events.Event{routedDNS(node, session, 1)}, nil, 1)
		require.NoError(t, err)
		_, err = spool.Enqueue(batch)
		require.NoError(t, err)
		gate := &heldPayloadAdmission{router.destination, make(chan struct{}), make(chan struct{})}
		client, err := eventforwarding.New(eventforwarding.Config{SourceNodeID: node, ProducerSessionID: session, Profile: profile, SharedDestinationAccess: gate}, spool)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(t.Context())
		manager.generation = &connection{ctx: ctx, cancel: cancel}
		manager.generation.accepting.Store(true)
		service := &delayedProfileService{entered: make(chan context.Context, 1), release: make(chan struct{}), opened: make(chan *eventsv1.EventIngressOpen, 1)}
		close(service.release)
		manager.eventClient = service
		routeCtx, stopRoute := context.WithCancel(t.Context())
		routeDone := make(chan struct{})
		go func() {
			defer close(routeDone)
			router.serve(routeCtx, client)
		}()
		<-gate.entered
		cleaned := make(chan struct{})
		go func() { manager.cleanup(); close(cleaned) }()
		<-ctx.Done()
		synctest.Wait()
		require.False(t, manager.IsConnected())
		_, current, _ := manager.beginEventAttempt()
		require.Nil(t, current)
		select {
		case <-cleaned:
			t.Error("cleanup returned while an old event attempt still owned local custody work")
		default:
		}
		close(gate.release)
		<-cleaned
		stopRoute()
		<-routeDone
		require.True(t, spool.HasPending())
		offered, err := spool.OfferedThrough(node, session)
		require.NoError(t, err)
		require.Zero(t, offered, "cancellation while waiting for custody must prevent an offer")
	})
}
