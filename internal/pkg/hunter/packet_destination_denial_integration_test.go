//go:build all

package hunter

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/failover"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

// This peer is a synthetic signed-denial issuer. It tests the hunter's trust
// and lifecycle boundaries without claiming a processor permission registry.
type rawRuntimeDenialPeer struct {
	legacyRawReceiver
	data.UnimplementedReliablePacketServiceServer
	signer        *packetreceipt.Signer
	authRequested chan struct{}
	issueDenial   chan struct{}
	registrations atomic.Int32
	products      atomic.Int32
}

func (p *rawRuntimeDenialPeer) RegisterHunter(ctx context.Context, request *management.HunterRegistration) (*management.RegistrationResponse, error) {
	p.registrations.Add(1)
	response, err := p.legacyRawReceiver.RegisterHunter(ctx, request)
	if err == nil {
		response.RawLinkTypeBits = request.RawLinkTypeBits
		response.PacketViewProfile = request.PacketViewProfile
	}
	return response, err
}

func (p *rawRuntimeDenialPeer) StreamReliablePackets(stream data.ReliablePacketService_StreamReliablePacketsServer) error {
	open, err := stream.Recv()
	if err != nil {
		return err
	}
	if open.GetProtocolVersion() != 1 || packetreceipt.ValidIdentity(open.GetIdentity()) != nil || open.GetBatch() != nil || len(open.GetLosses()) != 0 {
		return errors.New("invalid synthetic raw open")
	}
	if err := stream.Send(&data.ReliablePacketControl{ProtocolVersion: 1, Identity: proto.Clone(open.Identity).(*data.RawPacketIdentity), Control: &data.StreamControl{FlowControl: data.FlowControl_FLOW_CONTINUE}, RawLinkTypeBits: open.RawLinkTypeBits, PacketViewProfile: open.PacketViewProfile}); err != nil {
		return err
	}
	for {
		message, err := stream.Recv()
		if err != nil {
			return err
		}
		if message.GetBatch() != nil || len(message.GetLosses()) != 0 {
			p.products.Add(1)
		}
	}
}

func (p *rawRuntimeDenialPeer) AuthenticateDestination(ctx context.Context, request *data.RawDestinationAuthRequest) (*data.RawDestinationAuthStatement, error) {
	if err := packetreceipt.ValidateDestinationAuthRequest(request); err != nil {
		return nil, err
	}
	select {
	case p.authRequested <- struct{}{}:
	default:
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.issueDenial:
	}
	statement := &data.RawDestinationAuthStatement{Version: packetreceipt.DestinationAuthenticationVersion, Identity: proto.Clone(request.Identity).(*data.RawPacketIdentity), Challenge: bytes.Clone(request.Challenge), Decision: data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_PERMISSION_DENIED}
	if err := p.signer.SignDestinationAuthentication(statement); err != nil {
		return nil, err
	}
	return statement, nil
}

type rawDenialCaptureAttachment struct {
	ctx                     context.Context
	active, closing, joined chan struct{}
	source                  *lifecycleCaptureInterface
	closeOnce               sync.Once
}

func (a *rawDenialCaptureAttachment) Activate() error {
	a.source.offline = true
	close(a.active)
	return nil
}
func (a *rawDenialCaptureAttachment) Close() error {
	a.closeOnce.Do(func() { close(a.closing); <-a.ctx.Done(); close(a.joined) })
	return nil
}

type rawDenialCaptureInstaller struct{ attachment *rawDenialCaptureAttachment }

func (i rawDenialCaptureInstaller) Prepare(ctx context.Context, _ *pcap.Handle, _, _ string) (capture.PreparedFilter, error) {
	i.attachment.ctx = ctx
	return i.attachment, nil
}

type rawDenialNativeProcessor struct {
	protocolPassTestProcessor
	calls atomic.Int32
}

func (p *rawDenialNativeProcessor) ProcessPacket(capture.PacketInfo) bool {
	p.calls.Add(1)
	return true
}

func TestRawDestinationSignedDenialStopsActiveCaptureWithoutLosingCustody(t *testing.T) {
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	signer, err := packetreceipt.LoadSigner("receiver", certificate, key)
	require.NoError(t, err)
	peer := &rawRuntimeDenialPeer{signer: signer, authRequested: make(chan struct{}, 1), issueDenial: make(chan struct{})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})))
	management.RegisterManagementServiceServer(server, peer)
	data.RegisterReliablePacketServiceServer(server, peer)
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-serverDone) })
	delivery := packetforwarding.Config{DeliveryProfile: "reliable", AckScope: "receiver", DestinationID: "receiver", TrustedCert: certificate, Spool: packetforwarding.SpoolConfig{Directory: filepath.Join(t.TempDir(), "origin"), Protection: "private", MaxBytes: 1 << 20, MaxRecords: 16, MaxAge: time.Hour}}
	spoolConfig, err := delivery.SpoolConfig("edge")
	require.NoError(t, err)
	require.NoError(t, packetspool.Initialize(spoolConfig))
	spool, err := packetspool.Open(spoolConfig)
	require.NoError(t, err)
	packet := offlineRawPacket(t, 1)
	seed, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: packet.Packet.Data(), TimestampNs: packet.Packet.Metadata().Timestamp.UnixNano(), LinkType: uint32(packet.LinkType)}}})
	require.NoError(t, err)
	original := proto.Clone(seed.Batch).(*data.PacketBatch)
	identity := spool.Identity()
	require.NoError(t, spool.Close())
	h, err := New(Config{HunterID: "edge", ProcessorAddr: listener.Addr().String(), Failover: failover.Config{AttemptTimeout: 5 * time.Second, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond}, BufferSize: 16, BatchSize: 1, BatchTimeout: 10 * time.Millisecond, NoFilterPolicy: "allow", SupportedFilterTypes: []string{"bpf", "ip_address"}, TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, Packets: delivery})
	require.NoError(t, err)
	file, err := os.Create(filepath.Join(t.TempDir(), "source.pcap"))
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, file.Close())
	attachment := &rawDenialCaptureAttachment{active: make(chan struct{}), closing: make(chan struct{}), joined: make(chan struct{}), source: &lifecycleCaptureInterface{path: file.Name()}}
	var providers, nativeStarts atomic.Int32
	h.captureManager = huntercapture.New(huntercapture.Config{HunterID: "edge", BufferSize: 16, ForwardingPayloadPool: h.forwardingPayloadPool, AdmissionAllowed: h.packetDestinationProductionAllowed, FilterInstaller: rawDenialCaptureInstaller{attachment}, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		providers.Add(1)
		return []pcaptypes.PcapInterface{attachment.source}
	}}, context.Background())
	h.filterManager = filtering.New("edge", h.captureManager, h)
	require.NoError(t, h.filterManager.SetInitialFilters(nil))
	native := &rawDenialNativeProcessor{}
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(context.Context, *Hunter) (CaptureProtocolPass, error) {
		return CaptureProtocolPass{Processor: native, Start: func() { nativeStarts.Add(1) }}, nil
	}))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Start(ctx) }()
	joined := false
	t.Cleanup(func() {
		cancel()
		if !joined {
			select {
			case err := <-done:
				require.ErrorIs(t, err, huntershutdown.ErrIncompleteDelivery)
			case <-time.After(10 * time.Second):
				t.Error("hunter did not join")
			}
		}
		require.NoError(t, h.Close())
	})
	for _, barrier := range []<-chan struct{}{attachment.active, attachment.closing, peer.authRequested} {
		select {
		case <-barrier:
		case <-time.After(5 * time.Second):
			t.Fatal("active capture/authentication barrier not reached")
		}
	}
	require.True(t, h.captureManager.CaptureActive())
	require.NoError(t, attachment.ctx.Err())
	require.EqualValues(t, 1, providers.Load())
	require.EqualValues(t, 1, nativeStarts.Load())
	require.NotNil(t, h.reliablePacketProducer())
	close(peer.issueDenial)
	select {
	case <-attachment.joined:
	case <-time.After(5 * time.Second):
		t.Fatal("signed denial did not cancel active source cleanup")
	}
	require.ErrorIs(t, attachment.ctx.Err(), context.Canceled)
	require.Eventually(t, func() bool {
		return !h.captureManager.CaptureActive() && h.packetSpool.Status().DestinationAccess.Mode == destinationaccess.Blocked
	}, 5*time.Second, 5*time.Millisecond)
	require.Equal(t, destinationaccess.ReasonPermissionDenied, h.packetSpool.Status().DestinationAccess.Reason)
	require.False(t, h.captureReadyForStatus(), "a retained capture epoch does not grant readiness after destination denial")
	require.NoError(t, h.ctx.Err(), "committed denial closes capture while independent control remains alive")
	require.False(t, h.hasTerminalFault())
	require.Eventually(t, func() bool { return peer.registrations.Load() >= 2 }, 5*time.Second, 5*time.Millisecond, "independent control may retry without reopening input")
	require.EqualValues(t, 1, providers.Load())
	require.False(t, h.packetDestinationProductionAllowed())
	require.NoError(t, h.retainPacketBatch(terminalFaultBatch()), "unassigned callback work is a soft access refusal")
	require.True(t, h.captureManager.GetPacketBuffer().Send(offlineRawPacket(t, 2)))
	require.Eventually(t, func() bool { return h.ForwardingPayloadSnapshot().Bytes == 0 }, time.Second, time.Millisecond, "the live producer must release refused input before shutdown")
	require.Zero(t, native.calls.Load())
	require.EqualValues(t, 1, h.packetSpool.Status().LastSequence)
	cancel()
	select {
	case err := <-done:
		joined = true
		require.ErrorIs(t, err, huntershutdown.ErrIncompleteDelivery)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		var outcome *huntershutdown.Error
		require.ErrorAs(t, err, &outcome)
		require.True(t, outcome.OwnerJoined)
	case <-time.After(10 * time.Second):
		t.Fatal("hunter failed to join after denial")
	}
	require.Zero(t, native.calls.Load(), "closed production cannot enter native processing")
	require.Zero(t, peer.products.Load(), "readiness and denial cannot receive payload custody")
	require.False(t, h.hasTerminalFault())
	require.NoError(t, h.Close())
	reopened, err := packetspool.Open(spoolConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	require.Equal(t, identity, reopened.Identity())
	require.EqualValues(t, 1, reopened.Status().LastSequence)
	require.EqualValues(t, 1, reopened.Status().PendingRecords)
	require.Equal(t, destinationaccess.Blocked, reopened.Status().DestinationAccess.Mode)
	batches, err := reopened.BatchesAfter(0, 1)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	require.True(t, proto.Equal(original, batches[0]), "signed denial preserves original retained custody byte for byte")
}
