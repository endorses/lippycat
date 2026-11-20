package eventforwarding

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type rejectionPeerStream struct {
	Stream
	ctx       context.Context
	headers   metadata.MD
	headerErr error
}

func (s *rejectionPeerStream) Header() (metadata.MD, error) { return s.headers, s.headerErr }
func (s *rejectionPeerStream) Context() context.Context     { return s.ctx }

type rejectionWireStream struct {
	send func(*eventsv1.EventIngressMessage) error
	recv func() (*eventsv1.EventIngressControl, error)
}

func (s rejectionWireStream) Send(message *eventsv1.EventIngressMessage) error {
	return s.send(message)
}
func (s rejectionWireStream) Recv() (*eventsv1.EventIngressControl, error) { return s.recv() }

func rejectionAccepted() *eventsv1.EventIngressControl {
	return &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}
}

func TestAuthenticatedRejectionOnlyFromBoundStreamIO(t *testing.T) {
	for _, code := range []codes.Code{codes.Unauthenticated, codes.PermissionDenied} {
		for _, phase := range []string{"send_open", "receive_acceptance", "receive_control"} {
			t.Run(code.String()+"/"+phase, func(t *testing.T) {
				f := newAccessEventFixture(t, nil, nil, 0)
				original := status.Error(code, "remote diagnostic must not become a stored reason")
				var receives int
				stream := &rejectionPeerStream{ctx: f.peer, headers: f.headers, Stream: rejectionWireStream{
					send: func(*eventsv1.EventIngressMessage) error {
						if phase == "send_open" {
							return original
						}
						return nil
					},
					recv: func() (*eventsv1.EventIngressControl, error) {
						receives++
						if phase == "receive_acceptance" || receives > 1 {
							return nil, original
						}
						return rejectionAccepted(), nil
					},
				}}
				err := f.client.Serve(t.Context(), stream, func() {})
				require.ErrorIs(t, err, original)
				require.Equal(t, code, status.Code(err))
				reason, ok := AuthenticatedRejectionReason(fmt.Errorf("caller context: %w", err))
				require.True(t, ok)
				expected := destinationaccess.ReasonPermissionDenied
				if code == codes.Unauthenticated {
					expected = destinationaccess.ReasonAuthenticationRejected
				}
				require.Equal(t, expected, reason)
				require.NoError(t, reason.Validate())
				// Classification itself never changes any storage or access state.
				require.False(t, f.spool.Status().DestinationAccessPresent)
			})
		}
	}
}

func TestAuthenticatedRejectionIncludesPayloadSendFailure(t *testing.T) {
	f := newAccessEventFixture(t, nil, nil, 0)
	f.enqueue(t, 1)
	original := status.Error(codes.PermissionDenied, "revoked")
	wire := &blockedControlStream{recvBlocked: make(chan struct{}), canceled: make(chan struct{}), batchSendErr: original}
	stream := &rejectionPeerStream{Stream: wire, ctx: f.peer, headers: f.headers}
	err := f.client.Serve(t.Context(), stream, func() { close(wire.canceled) })
	require.ErrorIs(t, err, original)
	reason, ok := AuthenticatedRejectionReason(err)
	require.True(t, ok)
	require.Equal(t, destinationaccess.ReasonPermissionDenied, reason)
	require.Len(t, f.spool.Batches(), 1, "rejection cannot grant receiver custody")
}

func TestRejectionBeforeDestinationProofIsNotAuthenticated(t *testing.T) {
	for _, failure := range []string{"header_rejected", "missing_headers", "different_destination", "unverified_tls", "wrong_pin"} {
		t.Run(failure, func(t *testing.T) {
			f := newAccessEventFixture(t, nil, nil, 0)
			original := status.Error(codes.PermissionDenied, "untrusted rejection")
			var sends atomic.Int32
			stream := &rejectionPeerStream{ctx: f.peer, headers: f.headers, Stream: rejectionWireStream{
				send: func(*eventsv1.EventIngressMessage) error { sends.Add(1); return original },
				recv: func() (*eventsv1.EventIngressControl, error) { return nil, original },
			}}
			switch failure {
			case "header_rejected":
				stream.headerErr = original
			case "missing_headers":
				stream.headers = nil
			case "different_destination":
				var err error
				stream.headers, err = eventdest.ResponseHeaders("other-receiver")
				require.NoError(t, err)
			case "unverified_tls":
				stream.ctx = context.Background()
			case "wrong_pin":
				f.client.config.Destination.AuthoritySPKIFingerprint = strings.Repeat("cd", 32)
			}
			err := f.client.Serve(t.Context(), stream, func() {})
			require.Error(t, err)
			_, ok := AuthenticatedRejectionReason(err)
			require.False(t, ok)
			require.Zero(t, sends.Load(), "no Open can precede destination proof")
		})
	}
	// Even real verified TLS alone supplies no configured logical binding.
	f := newAccessEventFixture(t, nil, nil, 0)
	legacy, spool := newTestClient(t)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	original := status.Error(codes.Unauthenticated, "unbound peer")
	stream := &rejectionPeerStream{ctx: f.peer, headers: f.headers, Stream: rejectionWireStream{
		send: func(*eventsv1.EventIngressMessage) error { return original }, recv: func() (*eventsv1.EventIngressControl, error) { return nil, original },
	}}
	_, ok := AuthenticatedRejectionReason(legacy.Serve(t.Context(), stream, func() {}))
	require.False(t, ok)
}

func TestAuthenticatedStreamCancellationAndOtherStatusesAreNotRevocations(t *testing.T) {
	for _, code := range []codes.Code{codes.Canceled, codes.DeadlineExceeded, codes.Unavailable, codes.ResourceExhausted, codes.InvalidArgument, codes.Unknown} {
		t.Run(code.String(), func(t *testing.T) {
			f := newAccessEventFixture(t, nil, nil, 0)
			original := status.Error(code, "not a destination revocation")
			stream := &rejectionPeerStream{ctx: f.peer, headers: f.headers, Stream: rejectionWireStream{
				send: func(*eventsv1.EventIngressMessage) error { return original }, recv: func() (*eventsv1.EventIngressControl, error) { return nil, original },
			}}
			err := f.client.Serve(t.Context(), stream, func() {})
			require.ErrorIs(t, err, original)
			_, ok := AuthenticatedRejectionReason(err)
			require.False(t, ok)
		})
	}
	_, ok := AuthenticatedRejectionReason(status.Error(codes.PermissionDenied, "arbitrary status"))
	require.False(t, ok)
	_, ok = AuthenticatedRejectionReason(nil)
	require.False(t, ok)
}

func TestAuthenticatedStreamCannotLendProofToLocalAcceptanceFailure(t *testing.T) {
	f := newAccessEventFixture(t, nil, nil, 0)
	original := status.Error(codes.PermissionDenied, "local callback status")
	stream := f.stream(data.FlowControl_FLOW_CONTINUE)
	err := f.client.ServeNegotiated(t.Context(), stream, fakeStreamCancel(stream.fakeStream), nil, func() error { return original })
	require.ErrorIs(t, err, original)
	_, ok := AuthenticatedRejectionReason(err)
	require.False(t, ok)
}

func TestAuthenticatedStreamCannotLendProofToIndependentLossRPC(t *testing.T) {
	f := newAccessEventFixture(t, nil, nil, 0)
	carrier := &eventsv1.ProtocolEventBatch{SourceNodeId: "sensor", ProducerSessionId: f.producer.SessionID(), BatchSequence: 1, SemanticProfileRevision: 1, Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: "sensor", ProducerSessionId: f.producer.SessionID(), EventSequenceRanges: []*eventsv1.SequenceRange{{First: 1, Last: 1}}}}}}
	result, err := f.client.Enqueue(carrier)
	require.NoError(t, err)
	require.True(t, result.Stored)
	original := status.Error(codes.Unauthenticated, "independent RPC failure")
	stream := f.stream(data.FlowControl_FLOW_PAUSE)
	err = f.client.ServeNegotiatedWithLossReporter(t.Context(), stream, fakeStreamCancel(stream.fakeStream), nil, func() error { return nil }, func(context.Context, *eventsv1.ProtocolEventBatch) error { return original })
	require.ErrorIs(t, err, original)
	_, ok := AuthenticatedRejectionReason(err)
	require.False(t, ok)
}

// eofRejectionWire withholds its terminal receive status until cancellation.
// This makes Send's EOF win before the control worker can publish that status.
type eofRejectionWire struct {
	canceled       chan struct{}
	recvEntered    chan struct{}
	recvExited     chan struct{}
	sendCalls      atomic.Int32
	recvCalls      atomic.Int32
	activeRecv     atomic.Int32
	concurrentRecv atomic.Bool
	terminal       error
}

func (s *eofRejectionWire) Send(*eventsv1.EventIngressMessage) error {
	if s.sendCalls.Add(1) == 1 {
		return nil
	}
	<-s.recvEntered
	return io.EOF
}
func (s *eofRejectionWire) Recv() (*eventsv1.EventIngressControl, error) {
	if s.activeRecv.Add(1) != 1 {
		s.concurrentRecv.Store(true)
	}
	defer s.activeRecv.Add(-1)
	if s.recvCalls.Add(1) == 1 {
		return rejectionAccepted(), nil
	}
	close(s.recvEntered)
	defer close(s.recvExited)
	<-s.canceled
	return nil, s.terminal
}

func TestSendEOFPreservesVerifiedTerminalRejectionAndJoinsReceiver(t *testing.T) {
	for _, terminal := range []error{status.Error(codes.PermissionDenied, "revoked"), status.Error(codes.Unauthenticated, "credentials rejected"), io.EOF, context.Canceled, status.Error(codes.Canceled, "canceled")} {
		t.Run(fmt.Sprint(terminal), func(t *testing.T) {
			f := newAccessEventFixture(t, nil, nil, 0)
			f.enqueue(t, 1)
			wire := &eofRejectionWire{canceled: make(chan struct{}), recvEntered: make(chan struct{}), recvExited: make(chan struct{}), terminal: terminal}
			stream := &rejectionPeerStream{Stream: wire, ctx: f.peer, headers: f.headers}
			var cancellations atomic.Int32
			done := make(chan error, 1)
			go func() {
				done <- f.client.Serve(t.Context(), stream, func() { cancellations.Add(1); close(wire.canceled) })
			}()
			var err error
			select {
			case err = <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("Send EOF did not cancel and join the receive owner")
			}
			require.ErrorIs(t, err, io.EOF)
			reason, trusted := AuthenticatedRejectionReason(err)
			code := status.Code(terminal)
			if code == codes.PermissionDenied || code == codes.Unauthenticated {
				require.True(t, trusted)
				require.ErrorIs(t, err, terminal)
				expected := destinationaccess.ReasonPermissionDenied
				if code == codes.Unauthenticated {
					expected = destinationaccess.ReasonAuthenticationRejected
				}
				require.Equal(t, expected, reason)
			} else {
				require.False(t, trusted)
			}
			require.EqualValues(t, 1, cancellations.Load())
			require.False(t, wire.concurrentRecv.Load())
			require.EqualValues(t, 2, wire.recvCalls.Load())
			select {
			case <-wire.recvExited:
			default:
				t.Fatal("Serve returned before the receive owner exited")
			}
			require.Len(t, f.spool.Batches(), 1)
		})
	}
}

func TestInitialOpenEOFReadsOnlyCanceledVerifiedStreamStatus(t *testing.T) {
	for _, terminal := range []error{status.Error(codes.PermissionDenied, "open rejected"), io.EOF, context.Canceled} {
		t.Run(fmt.Sprint(terminal), func(t *testing.T) {
			f := newAccessEventFixture(t, nil, nil, 0)
			canceled := make(chan struct{})
			var receives, cancellations atomic.Int32
			stream := &rejectionPeerStream{ctx: f.peer, headers: f.headers, Stream: rejectionWireStream{
				send: func(*eventsv1.EventIngressMessage) error { return io.EOF },
				recv: func() (*eventsv1.EventIngressControl, error) { receives.Add(1); <-canceled; return nil, terminal },
			}}
			done := make(chan error, 1)
			go func() { done <- f.client.Serve(t.Context(), stream, func() { cancellations.Add(1); close(canceled) }) }()
			var err error
			select {
			case err = <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("initial EOF status read was not canceled")
			}
			require.ErrorIs(t, err, io.EOF)
			reason, trusted := AuthenticatedRejectionReason(err)
			if status.Code(terminal) == codes.PermissionDenied {
				require.True(t, trusted)
				require.Equal(t, destinationaccess.ReasonPermissionDenied, reason)
				require.ErrorIs(t, err, terminal)
			} else {
				require.False(t, trusted)
			}
			require.EqualValues(t, 1, receives.Load())
			require.EqualValues(t, 1, cancellations.Load())
			frontier, frontierErr := f.spool.OfferedThrough("sensor", f.producer.SessionID())
			require.NoError(t, frontierErr)
			require.Zero(t, frontier)
		})
	}
}

func TestUnboundInitialEOFDoesNotStartProofDrain(t *testing.T) {
	client, spool := newTestClient(t)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	var receives, cancellations atomic.Int32
	wire := rejectionWireStream{send: func(*eventsv1.EventIngressMessage) error { return io.EOF }, recv: func() (*eventsv1.EventIngressControl, error) {
		receives.Add(1)
		return nil, status.Error(codes.PermissionDenied, "unbound status")
	}}
	err := client.Serve(t.Context(), wire, func() { cancellations.Add(1) })
	require.ErrorIs(t, err, io.EOF)
	_, trusted := AuthenticatedRejectionReason(err)
	require.False(t, trusted)
	require.Zero(t, receives.Load())
	require.EqualValues(t, 1, cancellations.Load())
}

type eofBufferedControlWire struct {
	canceled        chan struct{}
	payloadStarted  chan struct{}
	controlReturned chan struct{}
	receiverExited  chan struct{}
	sendCalls       atomic.Int32
	recvCalls       atomic.Int32
	activeRecv      atomic.Int32
	concurrentRecv  atomic.Bool
	terminal        error
}

func (s *eofBufferedControlWire) Send(*eventsv1.EventIngressMessage) error {
	if s.sendCalls.Add(1) == 1 {
		return nil
	}
	close(s.payloadStarted)
	<-s.controlReturned
	return io.EOF
}
func (s *eofBufferedControlWire) Recv() (*eventsv1.EventIngressControl, error) {
	if s.activeRecv.Add(1) != 1 {
		s.concurrentRecv.Store(true)
	}
	defer s.activeRecv.Add(-1)
	switch s.recvCalls.Add(1) {
	case 1:
		return rejectionAccepted(), nil
	case 2:
		<-s.payloadStarted
		return &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW}, nil
	case 3:
		close(s.controlReturned)
		return &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW}, nil
	default:
		defer close(s.receiverExited)
		<-s.canceled
		return nil, s.terminal
	}
}

func TestSendEOFDrainsBufferedControlsThroughSoleCanceledReceiver(t *testing.T) {
	f := newAccessEventFixture(t, nil, nil, 0)
	f.enqueue(t, 1)
	original := status.Error(codes.PermissionDenied, "terminal denial behind buffered controls")
	wire := &eofBufferedControlWire{canceled: make(chan struct{}), payloadStarted: make(chan struct{}), controlReturned: make(chan struct{}), receiverExited: make(chan struct{}), terminal: original}
	stream := &rejectionPeerStream{Stream: wire, ctx: f.peer, headers: f.headers}
	done := make(chan error, 1)
	go func() { done <- f.client.Serve(t.Context(), stream, func() { close(wire.canceled) }) }()
	var err error
	select {
	case err = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("buffered controls prevented canceled terminal status collection")
	}
	require.ErrorIs(t, err, io.EOF)
	require.ErrorIs(t, err, original)
	reason, trusted := AuthenticatedRejectionReason(err)
	require.True(t, trusted)
	require.Equal(t, destinationaccess.ReasonPermissionDenied, reason)
	require.EqualValues(t, 4, wire.recvCalls.Load())
	require.False(t, wire.concurrentRecv.Load())
	select {
	case <-wire.receiverExited:
	default:
		t.Fatal("Serve returned before terminal receiver exit")
	}
	require.Len(t, f.spool.Batches(), 1)
}

func TestInitialOpenEOFDrainsBufferedAcceptanceBeforeTerminalStatus(t *testing.T) {
	f := newAccessEventFixture(t, nil, nil, 0)
	original := status.Error(codes.Unauthenticated, "terminal denial behind acceptance")
	canceled := make(chan struct{})
	var receives atomic.Int32
	stream := &rejectionPeerStream{ctx: f.peer, headers: f.headers, Stream: rejectionWireStream{
		send: func(*eventsv1.EventIngressMessage) error { return io.EOF },
		recv: func() (*eventsv1.EventIngressControl, error) {
			<-canceled
			if receives.Add(1) == 1 {
				return rejectionAccepted(), nil
			}
			return nil, original
		},
	}}
	err := f.client.Serve(t.Context(), stream, func() { close(canceled) })
	require.ErrorIs(t, err, io.EOF)
	require.ErrorIs(t, err, original)
	reason, trusted := AuthenticatedRejectionReason(err)
	require.True(t, trusted)
	require.Equal(t, destinationaccess.ReasonAuthenticationRejected, reason)
	require.EqualValues(t, 2, receives.Load())
}
