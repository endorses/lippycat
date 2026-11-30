//go:build all

package hunt

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type legacyFragmentRegistrationPeer struct {
	management.UnimplementedManagementServiceServer
	data.UnimplementedReliablePacketServiceServer
	offers chan [2]uint32
	opens  atomic.Uint64
}

func (p *legacyFragmentRegistrationPeer) RegisterHunter(_ context.Context, req *management.HunterRegistration) (*management.RegistrationResponse, error) {
	select {
	case p.offers <- [2]uint32{req.FragmentOriginalsVersion, req.FragmentViewRecipeVersion}:
	default:
	}
	return &management.RegistrationResponse{
		Accepted: true, AssignedId: req.HunterId, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
		OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion, PacketViewProfile: packetwire.OriginalPacketViewProfile,
		RawLinkTypeBits: packetwire.FullLinkTypeBits,
	}, nil
}

func (p *legacyFragmentRegistrationPeer) StreamReliablePackets(data.ReliablePacketService_StreamReliablePacketsServer) error {
	p.opens.Add(1)
	return status.Error(codes.Unimplemented, "legacy test peer")
}

func TestHuntVoIPReliableFragmentRegistrationRefusalKeepsAssignedCustody(t *testing.T) {
	const hunterID, processorID = "fragment-edge", "legacy-destination"
	dir := t.TempDir()
	certificate, key := voipReplayCertificate(t, dir, hunterID)
	config := reliableFragmentReplaySpool(t, dir, hunterID, processorID, certificate)
	input := filepath.Join(dir, "retained.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	frames := eventfixture.SIPFragmentFrames(t, false, 29, "selected")
	for i, frame := range frames {
		info := gopacket.CaptureInfo{Timestamp: time.Unix(1_700_000_000, int64(i)), CaptureLength: len(frame), Length: len(frame) + i}
		require.NoError(t, writer.WritePacket(info, frame))
	}
	require.NoError(t, file.Close())
	original := seedReliableFragmentReplay(t, config, input)
	digest, err := packetreceipt.BatchDigest(original)
	require.NoError(t, err)

	serverCertificate, err := tls.LoadX509KeyPair(certificate, key)
	require.NoError(t, err)
	rootCertificate, err := os.ReadFile(certificate)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(rootCertificate))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCertificate}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	})))
	peer := &legacyFragmentRegistrationPeer{offers: make(chan [2]uint32, 2)}
	management.RegisterManagementServiceServer(server, peer)
	data.RegisterReliablePacketServiceServer(server, peer)
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		if err := <-serverDone; !errors.Is(err, grpc.ErrServerStopped) {
			require.NoError(t, err)
		}
	})

	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	child := voipFileReplayCommand(ctx, hunterID, listener.Addr().String(), input, certificate, key, 1,
		"--packet-delivery-profile=reliable", "--preserve-fragment-originals", "--sip-port=", "--rtp-port-range=",
		"--shutdown-drain-timeout-ms=200", "--shutdown-timeout-ms=2000")
	var output bytes.Buffer
	child.Stdout, child.Stderr = &output, &output
	require.NoError(t, child.Start())
	childDone := make(chan struct{})
	var childErr error
	go func() {
		defer close(childDone)
		childErr = child.Wait()
	}()
	defer func() {
		cancel()
		<-childDone
	}()
	for range 2 {
		select {
		case offer := <-peer.offers:
			require.Equal(t, [2]uint32{packetwire.FragmentOriginalsVersion, packetwire.FragmentViewRecipeVersion}, offer)
		case <-childDone:
			t.Fatalf("hunter exited before retrying the incompatible registration: %s", output.String())
		case <-ctx.Done():
			t.Fatal("hunter did not reach both incompatible registration attempts")
		}
	}
	if signalErr := child.Process.Signal(os.Interrupt); signalErr != nil {
		require.ErrorIs(t, signalErr, os.ErrProcessDone)
	}
	select {
	case <-childDone:
	case <-ctx.Done():
		t.Fatal("hunter did not exit after the stop request")
	}
	require.NoError(t, ctx.Err())
	// An incompatible destination cannot acknowledge the retained record.
	require.Error(t, childErr)
	require.Contains(t, output.String(), "registration fragment originals selection 0 for offer 1")
	require.Zero(t, peer.opens.Load(), "downgrade is refused before a data stream opens")

	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	require.Equal(t, packetwire.FragmentOriginalsVersion, spool.FragmentOriginalsVersion())
	checked := spool.Status()
	require.Equal(t, 1, checked.PendingRecords)
	require.Zero(t, checked.AckedSequence)
	require.Equal(t, original.Sequence, checked.LastSequence)
	retained, err := spool.BatchesAfter(0, 2)
	require.NoError(t, err)
	require.Len(t, retained, 1)
	require.True(t, proto.Equal(original, retained[0]))
	after, err := packetreceipt.BatchDigest(retained[0])
	require.NoError(t, err)
	require.Equal(t, digest, after)
}

func seedReliableFragmentReplay(t *testing.T, config packetspool.Config, input string) *data.PacketBatch {
	t.Helper()
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	defer func() { require.NoError(t, spool.Close()) }()
	require.NoError(t, spool.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
	var admitted *data.PacketBatch
	err = capture.RunOfflineSourceOrderStream(t.Context(), []string{input}, "", capture.CaptureOptions{
		ReassembleIPFragments: true, RetainFragmentOriginals: true,
	}, func(_ context.Context, packets <-chan capture.PacketInfo) error {
		for info := range packets {
			envelope := captureadapter.FromPacketInfo(info, pipeline.SourcePCAPReplay)
			envelope.MatchedFilterIDs, envelope.DirectMatchedFilterIDs = []string{"selected-rule"}, []string{"selected-rule"}
			batch := &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{envelope}}
			wire, err := grpcadapter.ToPacketBatchWithOfflineFragmentViews(batch, packetwire.FragmentViewRecipeVersion)
			if err != nil {
				return err
			}
			result, err := spool.Enqueue(wire)
			if err != nil {
				return err
			}
			admitted = result.Batch
		}
		return nil
	})
	require.NoError(t, err)
	require.NotNil(t, admitted)
	require.EqualValues(t, 1, admitted.Sequence)
	require.Len(t, admitted.Packets[0].GetOfflineFragmentOriginals().GetRecords(), 2)
	return admitted
}
