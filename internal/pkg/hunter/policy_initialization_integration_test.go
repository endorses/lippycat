//go:build all

package hunter

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/failover"
	sharedfiltering "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// Blocking registration leaves the ordinary startup matcher installed while no
// remote policy response has yet been accepted. It does not replace the
// manager's policy initialization state or the capture/forwarding implementation.
type initializationBarrierPeer struct {
	management.UnimplementedManagementServiceServer
	data.UnimplementedDataServiceServer
	registration chan struct{}
	accept       chan struct{}
	packets      chan *data.PacketBatch
}

func (p *initializationBarrierPeer) RegisterHunter(ctx context.Context, request *management.HunterRegistration) (*management.RegistrationResponse, error) {
	select {
	case p.registration <- struct{}{}:
	default:
	}
	select {
	case <-p.accept:
		return &management.RegistrationResponse{Accepted: true, AssignedId: request.HunterId, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (p *initializationBarrierPeer) SubscribeFilters(_ *management.FilterRequest, stream grpc.ServerStreamingServer[management.FilterUpdate]) error {
	<-stream.Context().Done()
	return stream.Context().Err()
}
func (p *initializationBarrierPeer) Heartbeat(stream grpc.BidiStreamingServer[management.HunterHeartbeat, management.ProcessorHeartbeat]) error {
	for {
		heartbeat, err := stream.Recv()
		if err != nil {
			return err
		}
		if err := stream.Send(&management.ProcessorHeartbeat{TimestampNs: heartbeat.TimestampNs}); err != nil {
			return err
		}
	}
}
func (p *initializationBarrierPeer) StreamPackets(stream grpc.BidiStreamingServer[data.PacketBatch, data.StreamControl]) error {
	for {
		batch, err := stream.Recv()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if len(batch.Packets) != 0 {
			select {
			case p.packets <- batch:
			case <-stream.Context().Done():
				return stream.Context().Err()
			}
		}
		if err := stream.Send(&data.StreamControl{}); err != nil {
			return err
		}
	}
}

func TestOrdinaryHunterEmptyRegistrationInitializesAllowPolicy(t *testing.T) {
	peer := &initializationBarrierPeer{registration: make(chan struct{}, 1), accept: make(chan struct{}), packets: make(chan *data.PacketBatch, 4)}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	management.RegisterManagementServiceServer(server, peer)
	data.RegisterDataServiceServer(server, peer)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-served) })
	h, err := New(Config{HunterID: "initialization-edge", ProcessorAddr: listener.Addr().String(), CaptureInterfaces: emptyPathCaptureInterfaces(t), BufferSize: 16, BatchSize: 1, BatchTimeout: time.Millisecond, NoFilterPolicy: "allow", Failover: failover.Config{AttemptTimeout: 5 * time.Second, RetryInitial: time.Millisecond, RetryMax: time.Millisecond}})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan error, 1)
	go func() { finished <- h.Start(ctx) }()
	t.Cleanup(func() { cancel(); require.NoError(t, <-finished); require.NoError(t, h.Close()) })
	select {
	case <-peer.registration:
	case <-time.After(5 * time.Second):
		t.Fatal("hunter did not reach registration barrier")
	}
	af := h.applicationFilter // RegisterHunter executes after Start installs this matcher.
	require.NotNil(t, af)
	require.False(t, af.IsPolicyInitialized())
	packet := offlineRawPacket(t, 1)
	require.False(t, af.MatchPacket(packet.Packet), "configured allow is not an accepted empty policy")
	selected, ids, proof := af.MatchPacketWithSelectionProof(packet.Packet)
	require.False(t, selected)
	require.Empty(t, ids)
	require.Empty(t, proof, "uninitialized capture must not mint asynchronous selection authority")
	beforeHTTP, err := h.SnapshotHTTPSelection(packet, 1<<20)
	require.NoError(t, err)
	httpSelection, err := h.SelectHTTPOriginal(beforeHTTP)
	require.NoError(t, err)
	require.Nil(t, httpSelection.Forward)
	beforeMail, err := h.SnapshotMailSelection(packet, 1<<20)
	require.NoError(t, err)
	mailSelection, err := h.SelectMailOriginal(beforeMail)
	require.NoError(t, err)
	require.Nil(t, mailSelection.Forward)
	// Exercise completed-message event selection against the same installed
	// matcher and manager, without starting a second event transport/runtime.
	eventView := &Hunter{applicationFilter: af, filterManager: h.filterManager, config: dnsEventHunterConfig()}
	selector := dnsEventSelector{hunter: eventView}
	require.False(t, selector.MatchDNSMessage(dnsEventInput()))
	close(peer.accept)
	readyCtx, readyCancel := context.WithTimeout(ctx, 5*time.Second)
	defer readyCancel()
	mode, err := h.connectionManager.WaitAcceptedMode(readyCtx)
	require.NoError(t, err)
	require.Equal(t, management.ForwardingMode_FORWARDING_MODE_PACKETS, mode)
	require.True(t, af.IsPolicyInitialized(), "an explicitly accepted empty registration is policy")
	require.True(t, af.MatchPacket(packet.Packet))
	selected, ids, proof = af.MatchPacketWithSelectionProof(packet.Packet)
	require.True(t, selected)
	require.Empty(t, ids)
	require.NotEmpty(t, proof)
	current, currentIDs := af.CurrentSelection(proof)
	require.True(t, current)
	require.Empty(t, currentIDs)
	require.True(t, selector.MatchDNSMessage(dnsEventInput()))
	// A later explicit allow must not promote observations taken before policy.
	httpSelection, err = h.SelectHTTPOriginal(beforeHTTP)
	require.NoError(t, err)
	require.Nil(t, httpSelection.Forward)
	mailSelection, err = h.SelectMailOriginal(beforeMail)
	require.NoError(t, err)
	require.Nil(t, mailSelection.Forward)
	afterHTTP, err := h.SnapshotHTTPSelection(packet, 1<<20)
	require.NoError(t, err)
	httpSelection, err = h.SelectHTTPOriginal(afterHTTP)
	require.NoError(t, err)
	require.NotNil(t, httpSelection.Forward)
	afterMail, err := h.SnapshotMailSelection(packet, 1<<20)
	require.NoError(t, err)
	mailSelection, err = h.SelectMailOriginal(afterMail)
	require.NoError(t, err)
	require.NotNil(t, mailSelection.Forward)
	require.True(t, h.captureManager.GetPacketBuffer().Send(packet))
	select {
	case batch := <-peer.packets:
		require.Len(t, batch.Packets, 1)
		require.Equal(t, packet.Packet.Data(), batch.Packets[0].Data)
	case <-time.After(5 * time.Second):
		t.Fatal("accepted empty allow policy did not forward through production capture")
	}
}

// The restarter records actual capture mutations; all projection, validation,
// initialization, and matcher publication run through their real implementations.
type initializationCaptureSpy struct{ initial, restarted int }

func (s *initializationCaptureSpy) ApplyInitialFilters([]*management.Filter) error {
	s.initial++
	return nil
}
func (s *initializationCaptureSpy) Restart([]*management.Filter) error { s.restarted++; return nil }

func TestInitialPolicyPreflightRejectsApplicationCandidateBeforeCaptureMutation(t *testing.T) {
	newMatcher := func() *ApplicationFilter {
		af, err := NewApplicationFilter(nil)
		require.NoError(t, err)
		t.Cleanup(af.Close)
		require.NoError(t, af.SetSourceID("preflight-edge"))
		require.NoError(t, af.SetHTTPSelectionEnabled(true))
		af.SetNoFilterPolicy(NoFilterPolicyAllow)
		return af
	}
	af := newMatcher()
	capture := &initializationCaptureSpy{}
	manager := filtering.New("preflight-edge", capture, nil)
	require.NoError(t, manager.SetHTTPSelectionEnabled(true))
	manager.SetApplicationFilterUpdater(af)
	// The valid BPF requires initial kernel installation. Invalid HTTP syntax
	// now fails shared policy projection before application or capture changes.
	candidate := []*management.Filter{
		{Id: "capture", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true},
		{Id: "host", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "https://invalid.test/path", Enabled: true},
	}
	require.ErrorIs(t, manager.SetInitialFilters(candidate), sharedfiltering.ErrEffectivePolicy)
	require.Zero(t, capture.initial, "application preparation must precede kernel mutation")
	require.Zero(t, capture.restarted)
	require.Empty(t, manager.GetFilters())
	require.False(t, af.IsPolicyInitialized())
	packet := offlineRawPacket(t, 1)
	require.False(t, af.MatchPacket(packet.Packet))
	matched, ids, proof := af.MatchPacketWithSelectionProof(packet.Packet)
	require.False(t, matched)
	require.Empty(t, ids)
	require.Empty(t, proof)
	// A newly attached real matcher exposes the manager's initialization state:
	// rejected first policy must not replay an apparently confirmed empty policy.
	late := newMatcher()
	manager.SetApplicationFilterUpdater(late)
	require.False(t, late.IsPolicyInitialized())
	require.False(t, late.MatchPacket(packet.Packet))
	manager.SetApplicationFilterUpdater(af)
	require.NoError(t, manager.SetInitialFilters(nil))
	require.True(t, af.IsPolicyInitialized())
	require.True(t, af.MatchPacket(packet.Packet))
	require.Zero(t, capture.initial, "empty policy has no kernel selector to install")
	require.Zero(t, capture.restarted)
	manager.SetApplicationFilterUpdater(late)
	require.True(t, late.IsPolicyInitialized(), "the accepted empty policy is replayed to late matchers")
	require.True(t, late.MatchPacket(packet.Packet))
}
