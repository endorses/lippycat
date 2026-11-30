//go:build processor || tap || all

package processor

import (
	"sync/atomic"
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventregistration"
	"github.com/endorses/lippycat/internal/pkg/filterregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Hold a chosen control inside the transport until gRPC cancels the RPC when
// the handler returns. No client cancellation or explicit release is required.
type controlSendBarrier struct {
	match   func(any) bool
	blocked atomic.Bool
	entered chan struct{}
	exited  chan struct{}
}

type blockedControlStream struct {
	grpc.ServerStream
	barrier *controlSendBarrier
}

func (b *controlSendBarrier) interceptor(method string) grpc.ServerOption {
	return grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, next grpc.StreamHandler) error {
		if info.FullMethod == method {
			stream = &blockedControlStream{stream, b}
		}
		return next(srv, stream)
	})
}

func (s *blockedControlStream) block(v any) error {
	if s.barrier.match(v) && s.barrier.blocked.CompareAndSwap(false, true) {
		close(s.barrier.entered)
		<-s.Context().Done()
		close(s.barrier.exited)
		return s.Context().Err()
	}
	return nil
}

func (s *blockedControlStream) SendHeader(md metadata.MD) error {
	if err := s.block(md); err != nil {
		return err
	}
	return s.ServerStream.SendHeader(md)
}

func (s *blockedControlStream) SendMsg(msg any) error {
	if err := s.block(msg); err != nil {
		return err
	}
	return s.ServerStream.SendMsg(msg)
}

func TestEventRegistrationRetiresBlockedControl(t *testing.T) {
	for _, route := range []string{"direct-accepted", "relay-ack", "direct-flow"} {
		t.Run(route, func(t *testing.T) {
			kind := eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED
			if route == "relay-ack" {
				kind = eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK
			}
			if route == "direct-flow" {
				kind = eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW
			}
			barrier := &controlSendBarrier{entered: make(chan struct{}), exited: make(chan struct{}), match: func(v any) bool {
				c, ok := v.(*eventsv1.EventIngressControl)
				return ok && c.Kind == kind
			}}
			f := newEventRegistrationFixture(t, true, barrier.interceptor(eventsv1.EventService_StreamEvents_FullMethodName))
			var flow atomic.Int32
			f.p.eventIngress.flowControl = flow.Load
			batch := ingressBatch(t, 1, 1)
			id, relay := batch.SourceNodeId, ""
			if route == "relay-ack" {
				id, relay = "relay", "relay"
			}
			cert, _, _ := f.pki.identity(t, id)
			conn := f.dial(t, cert)
			gen, err := f.registerVersion(conn, id, relay != "", eventregistration.Version)
			require.NoError(t, err)
			ctx := eventregistration.WithGeneration(f.ctx, gen)
			s, err := eventsv1.NewEventServiceClient(conn).StreamEvents(ctx)
			require.NoError(t, err)
			open := eventIngressOpen(batch.SourceNodeId, eventsv1.EventKind_EVENT_KIND_DNS)
			open.Profile, open.RelayNodeId, open.ProducerSessionId = f.p.eventIngress.profile, relay, batch.ProducerSessionId
			require.NoError(t, s.Send(&eventsv1.EventIngressMessage{Message: &eventsv1.EventIngressMessage_Open{Open: open}}))
			if kind != eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED {
				accepted, err := s.Recv()
				require.NoError(t, err)
				require.Equal(t, eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, accepted.Kind)
				if route == "relay-ack" {
					require.NoError(t, s.Send(&eventsv1.EventIngressMessage{Message: &eventsv1.EventIngressMessage_Batch{Batch: batch}}))
				} else {
					flow.Store(1)
				}
			}
			select {
			case <-barrier.entered:
			case <-f.ctx.Done():
				t.Fatal("event control did not reach transport")
			}
			current, err := f.registerVersion(conn, id, relay != "", eventregistration.Version)
			require.NoError(t, err)
			_, err = s.Recv()
			require.Equal(t, codes.Aborted, status.Code(err))
			select {
			case <-barrier.exited:
			case <-f.ctx.Done():
				t.Fatal("retired event transport remained blocked")
			}
			fresh, err := f.openWithGeneration(t, conn, batch.SourceNodeId, batch.ProducerSessionId, relay, current)
			require.NoError(t, err)
			wal := f.p.eventIngress.wal
			wal.mu.Lock()
			before := wal.size
			wal.mu.Unlock()
			sendRegisteredEvent(t, fresh, batch)
			if route == "relay-ack" {
				wal.mu.Lock()
				after := wal.size
				wal.mu.Unlock()
				require.Equal(t, before, after, "retry must acknowledge the already committed batch without appending it again")
			}
			f.p.eventIngress.mu.Lock()
			accepted := f.p.eventIngress.sessions[ingressKey(batch.SourceNodeId, batch.ProducerSessionId)].batch
			f.p.eventIngress.mu.Unlock()
			require.EqualValues(t, 1, accepted)
		})
	}
}

func TestFilterRegistrationRetiresBlockedControl(t *testing.T) {
	for _, phase := range []string{"header", "snapshot", "update"} {
		t.Run(phase, func(t *testing.T) {
			barrier := &controlSendBarrier{entered: make(chan struct{}), exited: make(chan struct{}), match: func(v any) bool {
				switch c := v.(type) {
				case metadata.MD:
					return phase == "header"
				case *management.FilterUpdate:
					return c.Snapshot && phase == "snapshot" || !c.Snapshot && phase == "update"
				}
				return false
			}}
			f := newEventRegistrationFixture(t, false, barrier.interceptor(management.ManagementService_SubscribeFilters_FullMethodName))
			cert, _, _ := f.pki.identity(t, "edge")
			c := management.NewManagementServiceClient(f.dial(t, cert))
			gen := registerFilterSubscriber(t, f.ctx, c, "edge", filterregistration.Version)
			old := subscribeForFilterSnapshot(t, f.ctx, c, "edge", gen)
			var filterIDs []string
			if phase == "update" {
				requireFilterSnapshot(t, old, true)
				_, err := f.p.UpdateFilter(f.ctx, &management.Filter{Id: "current", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true, TargetHunters: []string{"edge"}})
				require.NoError(t, err)
				filterIDs = []string{"current"}
			}
			select {
			case <-barrier.entered:
			case <-f.ctx.Done():
				t.Fatal("filter control did not reach transport")
			}
			fresh := registerFilterSubscriber(t, f.ctx, c, "edge", filterregistration.Version)
			requireFilterStreamCode(t, old, codes.Aborted)
			select {
			case <-barrier.exited:
			case <-f.ctx.Done():
				t.Fatal("retired filter transport remained blocked")
			}
			requireFilterSnapshot(t, subscribeForFilterSnapshot(t, f.ctx, c, "edge", fresh), true, filterIDs...)
		})
	}
}
