//go:build linux && all

package hunt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

func TestHuntVoIPReliableLiveTCPRelayRefusalPreservesPendingRecords(t *testing.T) {
	t.Run("missing capability", func(t *testing.T) {
		testReliableLiveTCPRelayRefusal(t, true, packetwire.ErrLiveTCPOriginalsUnsupported.Error(), packetwire.LiveTCPOriginalsVersion)
	})
	t.Run("undelegated origin", func(t *testing.T) {
		testReliableLiveTCPRelayRefusal(t, false, "reliable raw relay origin delegation rejected", packetwire.LiveTCPOriginalsVersion)
	})
}

func TestHuntVoIPReliableLiveFragmentedTCPRelayRefusalPreservesPendingRecords(t *testing.T) {
	t.Run("authenticated v1-only peer", func(t *testing.T) {
		testReliableLiveTCPRelayRefusal(t, true, packetwire.ErrLiveTCPOriginalsUnsupported.Error(), packetwire.LiveTCPFragmentOriginalsVersion)
	})
	t.Run("undelegated origin", func(t *testing.T) {
		testReliableLiveTCPRelayRefusal(t, false, "reliable raw relay origin delegation rejected", packetwire.LiveTCPFragmentOriginalsVersion)
	})
}

func testReliableLiveTCPRelayRefusal(t *testing.T, legacy bool, diagnostic string, version uint32) {
	t.Helper()
	const edge, relayID, terminal = "live-tcp-edge", "live-tcp-relay", tcpReplayCentral
	dir := t.TempDir()
	trust, identities := fragmentRelayTrust(t, edge, relayID, terminal)
	origin := initializeCentralFragmentOrigin(t, dir, edge, terminal, identities[terminal].cert)
	assigned, physical := seedReliableLiveTCPOriginals(t, origin, true, version)
	digest, err := packetreceipt.BatchDigest(assigned)
	require.NoError(t, err)

	var address string
	var legacyPeer *legacyTCPReplayProcessor
	var legacyLivePeer *reliableLiveTCPV1Peer
	var config processor.Config
	var receiver *processor.Processor
	var joinReceiver func()
	if legacy {
		if version == packetwire.LiveTCPFragmentOriginalsVersion {
			address, legacyLivePeer = startReliableLiveTCPV1Peer(t, trust, identities[terminal])
			legacyPeer = legacyLivePeer.legacyTCPReplayProcessor
		} else {
			address, legacyPeer = startLegacyTCPReplayProcessor(t, trust, identities[terminal])
		}
	} else {
		config = fragmentRelayNodeConfig(dir, trust, terminal, identities[terminal])
		config.RelayOrigins = map[string][]string{relayID: {"another-origin"}}
		config.PacketCustody = terminalFragmentStore(t, dir, terminal, identities[terminal])
		receiver, err = processor.New(config)
		require.NoError(t, err)
		joinReceiver = startVoIPReplayProcessor(t, receiver)
		address = receiver.ListenAddr()
	}
	relays, upstream := startFragmentReplayRelays(t, dir, trust, edge, address, identities, []string{relayID})
	require.Eventually(t, func() bool {
		status, err := relays[0].node.GetHunterStatus(t.Context(), &management.StatusRequest{})
		route := status.GetProcessorStats().GetUpstreamRoute()
		return err == nil && route.GetConnected() && route.GetUpstreamProcessorId() == terminal
	}, 5*time.Second, time.Millisecond, "relay did not register upstream")

	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	id := identities[edge]
	// Reopen an assigned group without the original selection flag.
	child := liveFragmentHunterCommand(ctx, dir, "lo", upstream, edge, id.cert, id.key,
		"--tls-ca="+trust, "--sip-port=5060", "--packet-delivery-profile=reliable", "--packet-ack-scope=central",
		"--shutdown-drain-timeout-ms=200", "--shutdown-timeout-ms=2000")
	log := interruptReplayOnRefusal(t, ctx, cancel, child, diagnostic)
	require.NotContains(t, log, "Starting packet capture")
	require.NotContains(t, log, "Packet capture started")
	assertNoTCPReplayProducts(t, relays[0].node)
	if legacyPeer != nil {
		require.Zero(t, legacyPeer.reliableOpens.Load())
		require.Zero(t, legacyPeer.payloads.Load())
	}
	if legacyLivePeer != nil {
		require.True(t, legacyLivePeer.sawV2Offer.Load())
		require.True(t, legacyLivePeer.selectedV1.Load())
	}
	relays[0].join()
	if receiver != nil {
		assertNoTCPReplayProducts(t, receiver)
		joinReceiver()
		store, err := packetreceipt.Open(config.PacketCustody.Store)
		require.NoError(t, err)
		defer func() { require.NoError(t, store.Close()) }()
		require.Zero(t, store.LiveTCPOriginalsVersion())
		require.Zero(t, store.Stats().HistoryRecords)
		require.Zero(t, store.Stats().PendingRecords)
	}
	spool, err := packetspool.Open(origin)
	require.NoError(t, err)
	defer func() { require.NoError(t, spool.Close()) }()
	require.Equal(t, version, spool.LiveTCPOriginalsVersion())
	require.Zero(t, spool.OfflineProvenanceVersion())
	require.EqualValues(t, 1, spool.Status().LastSequence)
	require.Zero(t, spool.Status().AckedSequence)
	require.Equal(t, 1, spool.Status().PendingRecords)
	retained, err := spool.BatchesAfter(0, 2)
	require.NoError(t, err)
	require.Len(t, retained, 1)
	require.True(t, proto.Equal(assigned, retained[0]))
	require.Len(t, retained[0].Packets[0].GetLiveTcpOriginals().GetRecords(), len(physical))
	actual, err := packetreceipt.BatchDigest(retained[0])
	require.NoError(t, err)
	require.Equal(t, digest, actual)
}

type reliableLiveTCPV1Peer struct {
	*legacyTCPReplayProcessor
	sawV2Offer atomic.Bool
	selectedV1 atomic.Bool
}

func (p *reliableLiveTCPV1Peer) RegisterProcessor(ctx context.Context, req *management.ProcessorRegistration) (*management.ProcessorRegistrationResponse, error) {
	reply, err := p.legacyTCPReplayProcessor.RegisterProcessor(ctx, req)
	if err != nil {
		return nil, err
	}
	if req.GetReliableLiveTcpOriginalsV2() {
		p.sawV2Offer.Store(true)
	}
	if req.GetReliableLiveTcpOriginalsVersion() == packetwire.LiveTCPOriginalsVersion {
		reply.ReliableLiveTcpOriginalsVersion = packetwire.LiveTCPOriginalsVersion
		p.selectedV1.Store(true)
	}
	return reply, nil
}

func startReliableLiveTCPV1Peer(t *testing.T, trust string, identity fragmentRelayIdentity) (string, *reliableLiveTCPV1Peer) {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(identity.cert, identity.key)
	require.NoError(t, err)
	bundle, err := os.ReadFile(trust)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(bundle))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	})))
	peer := &reliableLiveTCPV1Peer{legacyTCPReplayProcessor: &legacyTCPReplayProcessor{ready: make(chan struct{}, 1)}}
	management.RegisterManagementServiceServer(server, peer)
	data.RegisterRelayDataServiceServer(server, peer)
	data.RegisterReliablePacketServiceServer(server, peer)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		if err := <-done; !errors.Is(err, grpc.ErrServerStopped) {
			require.NoError(t, err)
		}
	})
	return listener.Addr().String(), peer
}

func seedReliableLiveTCPOriginals(t *testing.T, origin packetspool.Config, ipv6 bool, version uint32) (*data.PacketBatch, []relayFragmentFrame) {
	t.Helper()
	const callID = "previous-live-tcp"
	const message = "INVITE sip:receiver.example.invalid SIP/2.0\r\nCall-ID: " + callID + "\r\nCSeq: 13 INVITE\r\nContent-Length: 0\r\n\r\n"
	const cut = 30
	first := replayTCPEthernetFrame(t, ipv6, 100, []byte(message[:cut]))
	last := replayTCPEthernetFrame(t, ipv6, 100+cut, []byte(message[cut:]))
	logical := replayTCPEthernetFrame(t, ipv6, 100, []byte(message))
	physical, ordinals := [][]byte{first, last}, []uint64{0, 1}
	var completions []packetview.TCPFragmentCompletion
	if version == packetwire.LiveTCPFragmentOriginalsVersion {
		first = eventfixture.TCPFragmentFixtureWholeFrame(t, ipv6, 200, 100, []byte(message[:cut]))
		logical = eventfixture.TCPFragmentFixtureWholeFrame(t, ipv6, 200, 100, []byte(message))
		fragments := eventfixture.TCPFragmentFrames(t, ipv6, 201, 100+cut, []byte(message[cut:]))
		// The message's last TCP byte is present before the first TCP segment arrives.
		physical, ordinals = [][]byte{fragments[1], fragments[0], first}, []uint64{0, 1, 2}
		complete := packetview.TCPFragmentCompletion{Ordinal: 1, Known: true}
		completions = []packetview.TCPFragmentCompletion{complete, complete, {}}
	}
	at := time.Unix(1_700_000_000, 942_143_567)
	const index = 4
	var originals []*packetview.OriginalRecord
	var frames []relayFragmentFrame
	for i, frame := range physical {
		stamp := at.Add(time.Duration(i) * time.Nanosecond)
		capture := gopacket.CaptureInfo{Timestamp: stamp, CaptureLength: len(frame), Length: len(frame), InterfaceIndex: index}
		record, err := packetview.NewOriginalRecord(frame, layers.LinkTypeEthernet, capture, packetview.Recipe{Version: packetview.Version})
		require.NoError(t, err)
		originals = append(originals, record)
		frames = append(frames, relayFragmentFrame{frame, stamp.UnixNano(), capture.Length, capture.CaptureLength})
	}
	packet := &data.CapturedPacket{
		Data: logical, LinkType: uint32(layers.LinkTypeEthernet), TimestampNs: frames[1].timestampNS,
		CaptureLength: uint32(len(logical)), OriginalLength: uint32(len(logical)), InterfaceIndex: index, InterfaceName: "previous-interface",
		MatchedFilterIds: []string{"selected"}, DirectMatchedFilterIds: []string{"selected"},
		Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: callID, Method: "INVITE", CseqMethod: "INVITE", CseqNumber: 13}},
	}
	var err error
	packet.LiveTcpOriginals, err = packetwire.BorrowLiveTCPOriginalsForVersion(packet, originals, ordinals, completions, packetview.LiveTCPProvenance{
		CaptureEpoch: "previous-live-capture", PolicyGeneration: 1, CompletionOrdinal: 1,
	}, version)
	require.NoError(t, err)
	spool, err := packetspool.Open(origin)
	require.NoError(t, err)
	defer func() { require.NoError(t, spool.Close()) }()
	require.NoError(t, spool.PrepareLiveTCPOriginals(version))
	result, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{packet}})
	require.NoError(t, err)
	require.True(t, result.Stored)
	return result.Batch, frames
}
