//go:build hunter || all

package hunter

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type hunterAccessPeer struct {
	eventsv1.UnimplementedEventServiceServer
	opened     chan *eventsv1.EventIngressOpen
	batches    chan *eventsv1.ProtocolEventBatch
	rejectNext atomic.Bool
}

func (p *hunterAccessPeer) StreamEvents(stream eventsv1.EventService_StreamEventsServer) error {
	if err := eventdest.ValidateRequest(stream.Context(), eventFixtureReceiverID); err != nil {
		return err
	}
	headers, err := eventdest.ResponseHeaders(eventFixtureReceiverID)
	if err != nil {
		return err
	}
	if err = stream.SendHeader(headers); err != nil {
		return err
	}
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	if first.GetOpen() == nil {
		return io.ErrUnexpectedEOF
	}
	p.opened <- proto.Clone(first.GetOpen()).(*eventsv1.EventIngressOpen)
	if p.rejectNext.Swap(false) {
		return status.Error(codes.PermissionDenied, "current destination permission withdrawn")
	}
	if err = stream.Send(&eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}); err != nil {
		return err
	}
	for {
		message, err := stream.Recv()
		if err != nil {
			return err
		}
		if batch := message.GetBatch(); batch != nil {
			p.batches <- proto.Clone(batch).(*eventsv1.ProtocolEventBatch)
		}
	}
}
func newHunterAccessConfig(t *testing.T) (Config, *hunterAccessPeer, *grpc.ClientConn) {
	t.Helper()
	pair, cert, key, roots := eventFixtureTLS(t)
	peer := &hunterAccessPeer{opened: make(chan *eventsv1.EventIngressOpen, 8), batches: make(chan *eventsv1.ProtocolEventBatch, 8)}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})))
	eventsv1.RegisterEventServiceServer(server, peer)
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-serverDone) })
	config := Config{HunterID: "access-hunter", ProcessorAddr: listener.Addr().String(), ForwardMode: "events", EventDeliveryProfile: "reliable", EventSpoolDir: filepath.Join(t.TempDir(), "spool"), TLSEnabled: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key, EventDestination: eventFixtureBinding(t, cert)}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := grpc.DialContext(ctx, config.ProcessorAddr, grpc.WithBlock(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{pair}})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	return config, peer, conn
}
func initializeAccessHunter(t *testing.T, config Config) *Hunter {
	t.Helper()
	h, err := New(config)
	require.NoError(t, err)
	h.ctx, h.cancel = context.WithCancel(context.Background())
	require.NoError(t, h.initializeEventForwarding())
	t.Cleanup(func() { h.cancel(); closeDNSEventPipeline(t, h); require.NoError(t, h.Close()) })
	return h
}
func retainHunterAccessEvent(t *testing.T, h *Hunter) *eventsv1.ProtocolEventBatch {
	t.Helper()
	session := h.eventForwarder.ProducerSessionID()
	node := h.config.HunterID
	event := events.NewDNSEvent(events.Envelope{Timestamp: time.Unix(1, 0), NodeID: node, ProducerSessionID: session, EventSequence: 1, EventID: events.DeliveryEventID(node, session, 1), UID: "retained-access", CaptureScope: events.CaptureScopeFull, Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53}})
	batch, err := protoadapter.ToProtoBatch(node, session, 1, []events.Event{event}, nil, 1)
	require.NoError(t, err)
	result, err := h.eventForwarder.Enqueue(batch)
	require.NoError(t, err)
	require.True(t, result.Stored)
	return h.eventSpool.Batches()[0]
}
func serveHunterAccess(t *testing.T, h *Hunter, conn *grpc.ClientConn) (<-chan error, func()) {
	t.Helper()
	attempt, err := h.prepareEventAccess(h.eventForwarder)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	bound, err := eventdest.WithBinding(ctx, h.config.EventDestination)
	require.NoError(t, err)
	stream, err := eventsv1.NewEventServiceClient(conn).StreamEvents(bound)
	require.NoError(t, err)
	accepted := make(chan error, 1)
	done := make(chan error, 1)
	go func() {
		reported := false
		err := h.eventForwarder.ServeNegotiated(ctx, stream, cancel, protoadapter.SupportedKinds(false), func() error { reported = true; err := attempt.Accepted(); accepted <- err; return err })
		if reason, proven := eventforwarding.AuthenticatedRejectionReason(err); proven {
			err = errors.Join(err, attempt.Rejected(reason))
		}
		if !reported {
			accepted <- err
		}
		done <- err
	}()
	return accepted, func() {
		cancel()
		select {
		case err := <-done:
			require.Error(t, err)
		case <-time.After(3 * time.Second):
			t.Error("event access stream failed to join")
		}
	}
}

func TestHunterEventAccessRestartRequiresExplicitIntentAfterRealAcceptedOpen(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(map[bool]string{false: "omitted", true: "explicit_enabled"}[explicit], func(t *testing.T) {
			config, peer, conn := newHunterAccessConfig(t)
			old := initializeAccessHunter(t, config)
			original := retainHunterAccessEvent(t, old)
			require.NoError(t, old.eventSpool.BlockDestination(destinationaccess.ReasonOperatorBlock))
			blocked := old.eventSpool.Status().DestinationAccess
			old.cancel()
			closeDNSEventPipeline(t, old)
			if explicit {
				config.EventDestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}
			}
			h := initializeAccessHunter(t, config)
			require.Equal(t, blocked, h.eventSpool.Status().DestinationAccess)
			accepted, stop := serveHunterAccess(t, h, conn)
			defer stop()
			select {
			case err := <-accepted:
				require.NoError(t, err)
			case <-time.After(3 * time.Second):
				t.Fatal("real TLS accepted Open did not complete")
			}
			if explicit {
				select {
				case batch := <-peer.batches:
					require.True(t, proto.Equal(original, batch))
				case <-time.After(3 * time.Second):
					t.Fatal("explicit enable failed to replay custody")
				}
				require.True(t, h.eventDestinationProductionAllowed())
			} else {
				require.Equal(t, blocked, h.eventSpool.Status().DestinationAccess)
				require.False(t, h.eventDestinationProductionAllowed())
				select {
				case batch := <-peer.batches:
					t.Fatalf("omitted intent handed off payload: %v", batch)
				case <-time.After(100 * time.Millisecond):
				}
			}
		})
	}
}

func TestHunterEventAccessExplicitBlockAndReblockKeepImmutableEnableTarget(t *testing.T) {
	config, peer, conn := newHunterAccessConfig(t)
	config.EventDestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}
	old := initializeAccessHunter(t, config)
	require.False(t, old.eventDestinationProductionAllowed())
	require.Equal(t, destinationaccess.ReasonOperatorBlock, old.eventSpool.Status().DestinationAccess.Reason)
	old.cancel()
	closeDNSEventPipeline(t, old)
	config.EventDestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}
	h := initializeAccessHunter(t, config)
	target := h.eventDestinationAccess.enableTarget
	require.NotNil(t, target)
	require.NoError(t, h.eventSpool.BlockDestination(destinationaccess.ReasonPermissionDenied))
	newer := h.eventSpool.Status().DestinationAccess
	accepted, stop := serveHunterAccess(t, h, conn)
	defer stop()
	select {
	case err := <-accepted:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("accepted Open did not complete")
	}
	require.Equal(t, newer, h.eventSpool.Status().DestinationAccess)
	require.False(t, h.eventDestinationProductionAllowed())
	require.NotEqual(t, *target, newer)
	require.Empty(t, peer.batches)
}

func TestHunterEventAccessStalePolicyCannotEnableOrRejectReplacement(t *testing.T) {
	config, _, _ := newHunterAccessConfig(t)
	config.EventDestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}
	h := initializeAccessHunter(t, config)
	old, err := h.prepareEventAccess(h.eventForwarder)
	require.NoError(t, err)
	policy, present := h.eventSpool.SessionPolicy()
	require.True(t, present)
	policy.ProducerSessionID = "30313233343536373839616263646566"
	policy.AnalysisFingerprint = "replacement-policy"
	require.NoError(t, h.eventSpool.ResetSession(policy))
	before := h.eventSpool.Status().DestinationAccess
	require.ErrorIs(t, old.Accepted(), destinationaccess.ErrStateChanged)
	require.ErrorIs(t, old.Rejected(destinationaccess.ReasonAuthenticationRejected), destinationaccess.ErrStateChanged)
	require.Equal(t, before, h.eventSpool.Status().DestinationAccess)
	_, err = h.prepareEventAccess(h.eventForwarder)
	require.ErrorIs(t, err, destinationaccess.ErrStateChanged)
}

func TestHunterEventAccessDisconnectedMaintenanceExpiresExactCustodyAndJoins(t *testing.T) {
	config, _, _ := newHunterAccessConfig(t)
	config.EventSpoolMaxAge = 100 * time.Millisecond
	h := initializeAccessHunter(t, config)
	original := retainHunterAccessEvent(t, h)
	require.NoError(t, h.eventSpool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	stop := h.startEventDestinationMaintenance()
	defer stop()
	require.Eventually(t, func() bool {
		state := h.eventSpool.Status()
		return state.PendingRecords == 0 && state.PendingLosses == 1
	}, 3*time.Second, 5*time.Millisecond)
	require.Empty(t, h.eventSpool.Batches())
	require.False(t, h.eventDestinationProductionAllowed())
	result, err := h.eventSpool.FlushPendingLosses(config.HunterID, original.ProducerSessionId, 2, 1)
	require.NoError(t, err)
	require.True(t, result.Stored)
	carriers := h.eventSpool.Batches()
	require.Len(t, carriers, 1)
	require.Empty(t, carriers[0].Events)
	require.Len(t, carriers[0].Stats.Losses, 1)
	require.Equal(t, uint64(1), carriers[0].Stats.Losses[0].Count)
	require.Equal(t, []*eventsv1.SequenceRange{{First: 1, Last: 1}}, carriers[0].Stats.Losses[0].EventSequenceRanges)
	frontier, err := h.eventSpool.OfferedThrough(config.HunterID, original.ProducerSessionId)
	require.NoError(t, err)
	require.Zero(t, frontier)
	stop()
	require.NoError(t, h.eventSpool.Close())
	require.False(t, h.hasTerminalFault(), "joined maintenance cannot observe its owner's later close")
}

func TestHunterEventAccessAcceptedReconnectCannotClearLaterAuthenticatedRejection(t *testing.T) {
	config, peer, conn := newHunterAccessConfig(t)
	config.EventDestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}
	old := initializeAccessHunter(t, config)
	old.cancel()
	closeDNSEventPipeline(t, old)
	config.EventDestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}
	h := initializeAccessHunter(t, config)
	captured, err := h.prepareEventAccess(h.eventForwarder)
	require.NoError(t, err)
	accepted, stop := serveHunterAccess(t, h, conn)
	select {
	case err := <-accepted:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("initial accepted Open did not complete")
	}
	require.Equal(t, destinationaccess.Enabled, h.eventSpool.Status().DestinationAccess.Mode)
	stop()
	peer.rejectNext.Store(true)
	rejected, stopRejected := serveHunterAccess(t, h, conn)
	select {
	case err := <-rejected:
		require.Error(t, err)
		reason, proven := eventforwarding.AuthenticatedRejectionReason(err)
		require.True(t, proven)
		require.Equal(t, destinationaccess.ReasonPermissionDenied, reason)
	case <-time.After(3 * time.Second):
		t.Fatal("authenticated rejection did not arrive")
	}
	stopRejected()
	blocked := h.eventSpool.Status().DestinationAccess
	require.Equal(t, destinationaccess.Blocked, blocked.Mode)
	require.NoError(t, captured.Accepted(), "delayed callback from first successful Open cannot renew intent")
	require.Equal(t, blocked, h.eventSpool.Status().DestinationAccess)
	accepted, stop = serveHunterAccess(t, h, conn)
	defer stop()
	select {
	case err := <-accepted:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("reconnect accepted Open did not complete")
	}
	require.Equal(t, blocked, h.eventSpool.Status().DestinationAccess)
	require.False(t, h.eventDestinationProductionAllowed())
}

func TestHunterEventAccessCleanupClassificationPreservesHardFailures(t *testing.T) {
	cleanup := &eventspool.CleanupError{Operation: "remove", Path: "retired", Err: errors.New("cleanup failed")}
	for _, err := range []error{cleanup, fmt.Errorf("context: %w", cleanup), errors.Join(cleanup, fmt.Errorf("context: %w", cleanup))} {
		require.True(t, eventAccessCleanupOnly(err))
		require.NoError(t, eventAccessPublicationError(err))
	}
	for _, hard := range []error{errors.New("hard storage fault"), eventspool.ErrDurabilityUncertain, eventspool.ErrCheckpointRequired, &securestore.CommitError{Outcome: securestore.Uncertain, Op: "publish access", Err: errors.New("uncertain publication")}} {
		for _, err := range []error{errors.Join(cleanup, hard), fmt.Errorf("context: %w", errors.Join(hard, cleanup))} {
			require.False(t, eventAccessCleanupOnly(err))
			require.Same(t, err, eventAccessPublicationError(err))
			require.ErrorIs(t, eventAccessPublicationError(err), hard)
		}
	}
	require.False(t, eventAccessCleanupOnly(nil))
}

func TestHunterEventAccessMaintenanceStorageFaultBecomesTerminal(t *testing.T) {
	config, _, _ := newHunterAccessConfig(t)
	config.EventDestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}
	h := initializeAccessHunter(t, config)
	require.NoError(t, h.eventSpool.Close())
	stop := h.startEventDestinationMaintenance()
	defer stop()
	require.Eventually(t, h.hasTerminalFault, 3*time.Second, 5*time.Millisecond)
	require.ErrorIs(t, h.terminalError(), eventspool.ErrClosed)
	require.False(t, h.eventDestinationProductionAllowed())
	stop()
}
