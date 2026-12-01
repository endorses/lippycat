//go:build all

package hunt

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

type tcpReplayRecord struct {
	data []byte
	info gopacket.CaptureInfo
}

const tcpReplayHunter, tcpReplayCentral = "tcp-original-edge", "tcp-original-receiver"

func TestHuntVoIPFileReplayPreservesTCPOriginalsAtProcessor(t *testing.T) {
	testHuntVoIPFileReplayPreservesTCPOriginals(t, nil, false)
}

func TestHuntVoIPReliableFileReplayPreservesTCPOriginalsAtProcessor(t *testing.T) {
	testHuntVoIPFileReplayPreservesTCPOriginals(t, nil, true)
}

func TestHuntVoIPFileReplayPreservesTCPOriginalsThroughRelays(t *testing.T) {
	for _, relays := range [][]string{{"tcp-near"}, {"tcp-near", "tcp-far"}} {
		t.Run(fmt.Sprintf("%d relays", len(relays)), func(t *testing.T) {
			testHuntVoIPFileReplayPreservesTCPOriginals(t, relays, false)
		})
	}
}

func TestHuntVoIPReliableFileReplayPreservesTCPOriginalsThroughRelays(t *testing.T) {
	for _, relays := range [][]string{{"tcp-near"}, {"tcp-near", "tcp-far"}} {
		t.Run(fmt.Sprintf("%d relays", len(relays)), func(t *testing.T) {
			testHuntVoIPFileReplayPreservesTCPOriginals(t, relays, true)
		})
	}
}

func testHuntVoIPFileReplayPreservesTCPOriginals(t *testing.T, relayIDs []string, reliable bool) {
	t.Helper()
	const passes = 2
	for _, family := range []struct {
		name string
		ipv6 bool
	}{{name: "IPv4"}, {name: "IPv6", ipv6: true}} {
		t.Run(family.name, func(t *testing.T) {
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			written, inherited, coalesced := writeTCPReplayFixture(t, input, family.ipv6)
			trust, ids := fragmentRelayTrust(t, append([]string{tcpReplayHunter, tcpReplayCentral}, relayIDs...)...)
			pcap := processor.DefaultPcapWriterConfig()
			pcap.Enabled, pcap.OutputDir = true, filepath.Join(dir, "calls")
			cfg := fragmentRelayNodeConfig(dir, trust, tcpReplayCentral, ids[tcpReplayCentral])
			cfg.WriteFile, cfg.PcapWriterConfig = output, pcap
			delivery := "best-effort"
			var routeArgs []string
			var spoolConfig packetspool.Config
			if reliable {
				delivery = "reliable"
				central := ids[tcpReplayCentral]
				if len(relayIDs) == 0 {
					spoolConfig = configureReliableFragmentReplay(t, &cfg, dir, tcpReplayHunter, central.cert, central.key)
				} else {
					spoolConfig = initializeCentralFragmentOrigin(t, dir, tcpReplayHunter, tcpReplayCentral, central.cert)
					cfg.PacketCustody = terminalFragmentStore(t, dir, tcpReplayCentral, central)
					routeArgs = append(routeArgs, "--packet-ack-scope=central")
				}
			}
			filters := []*management.Filter{{Id: "selected-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true}}
			var terminalFilters []*management.Filter
			if len(relayIDs) != 0 {
				cfg.RelayOrigins = map[string][]string{relayIDs[0]: {tcpReplayHunter}}
			} else {
				terminalFilters = filters
			}
			p, err := processor.New(cfg)
			require.NoError(t, err)
			join := startVoIPReplayProcessor(t, p, terminalFilters...)
			relays, upstream := startFragmentReplayRelays(t, dir, trust, tcpReplayHunter, p.ListenAddr(), ids, relayIDs, filters...)
			hunter := ids[tcpReplayHunter]
			args := append(routeArgs, "--tls-ca="+trust, "--preserve-tcp-originals", "--packet-delivery-profile="+delivery, "--batch-size=2")
			runVoIPFileReplay(t, tcpReplayHunter, upstream, input, hunter.cert, hunter.key, passes, args...)
			require.EqualValues(t, passes*3, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
			status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
			require.NoError(t, err)
			stats := status.GetProcessorStats()
			receiver := stats.GetRawPackets().GetReceiver()
			if reliable {
				require.NotNil(t, receiver)
				require.EqualValues(t, passes*3, receiver.GetCheckpointedPacketProducts())
				require.Zero(t, receiver.GetDuplicatePacketProducts())
			} else {
				require.Nil(t, receiver)
			}
			reports := stats.GetPacketBatchReports().GetReports()
			require.Len(t, reports, 1)
			require.Equal(t, tcpReplayHunter, reports[0].GetSourceId())
			require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, reports[0].GetReplay())
			if reliable {
				require.NotNil(t, reports[0].Duplicate)
				require.False(t, *reports[0].Duplicate)
			} else {
				require.Nil(t, reports[0].Duplicate)
			}
			if len(relayIDs) != 0 {
				require.Equal(t, management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY, reports[0].GetIngress())
				require.Equal(t, relayIDs[0], reports[0].GetPeerId())
			} else {
				require.Equal(t, management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT, reports[0].GetIngress())
			}
			for _, relay := range relays {
				require.Zero(t, relay.node.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
				status, err := relay.node.GetHunterStatus(t.Context(), &management.StatusRequest{})
				require.NoError(t, err)
				require.Nil(t, status.GetProcessorStats().GetRawPackets().GetReceiver())
			}

			// Check the accepted outputs before stopping the processor. A clean
			// transport EOF must join the accepted PCAP work for each pass.
			require.Equal(t, passes, checkForwardedTCPRecords(t, output, written, inherited, coalesced))
			calls, err := filepath.Glob(filepath.Join(pcap.OutputDir, "*.pcap"))
			require.NoError(t, err)
			var callPasses int
			for _, path := range calls {
				callPasses += checkForwardedTCPRecords(t, path, written, inherited, coalesced)
			}
			require.Equal(t, passes, callPasses)
			if reliable {
				for i := len(relays) - 1; i >= 0; i-- {
					relays[i].join()
				}
				join()
				spool, err := packetspool.Open(spoolConfig)
				require.NoError(t, err)
				defer func() { require.NoError(t, spool.Close()) }()
				require.Equal(t, packetwire.OfflineTCPOriginalsVersion, spool.OfflineTCPOriginalsVersion())
				state := spool.Status()
				require.EqualValues(t, 2, state.LastSequence)
				require.Equal(t, state.LastSequence, state.AckedSequence)
				require.True(t, state.RetirementConfirmed)
				require.Zero(t, state.PendingRecords)
				identity := spool.Identity()
				require.Equal(t, tcpReplayCentral, identity.DestinationID)
				require.Equal(t, spoolConfig.AckScope, identity.AckScope)

				store, err := packetreceipt.Open(cfg.PacketCustody.Store)
				require.NoError(t, err)
				defer func() { require.NoError(t, store.Close()) }()
				require.Equal(t, packetwire.OfflineTCPOriginalsVersion, store.OfflineTCPOriginalsVersion())
				require.Equal(t, passes*2, store.Stats().HistoryRecords)
				require.Equal(t, passes, store.Stats().Sessions)
				require.Zero(t, store.Stats().PendingRecords)
			}
		})
	}
}

func writeTCPReplayFixture(t *testing.T, path string, ipv6 bool) (physical []tcpReplayRecord, inherited, coalesced []byte) {
	t.Helper()
	const callID = "tcp-original-call"
	invite := eventfixture.DialogMessage("selected", callID, "INVITE sip:peer@example.invalid SIP/2.0", "remote", "z9hG4bK-1", "1 INVITE", "", "")
	inherited = eventfixture.DialogMessage("unknown", callID, "UPDATE sip:peer@example.invalid SIP/2.0", "remote", "z9hG4bK-2", "2 UPDATE", "", "")
	coalesced = eventfixture.DialogMessage("selected", callID, "UPDATE sip:peer@example.invalid SIP/2.0", "remote", "z9hG4bK-3", "3 UPDATE", "", "")
	excluded := eventfixture.DialogMessage("excluded", "excluded-neighbor", "INVITE sip:peer@example.invalid SIP/2.0", "remote", "z9hG4bK-excluded", "1 INVITE", "", "")
	cut := len(invite) / 2
	payloads := [][]byte{invite[:cut], invite[cut:], inherited, append(bytes.Clone(coalesced), excluded...)}
	file, err := os.Create(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	at := time.Unix(1_700_000_000, 942_143_567)
	sequence := uint32(109)
	for i, payload := range payloads {
		frame := replayTCPEthernetFrame(t, ipv6, sequence, payload)
		sequence += uint32(len(payload))
		ci := gopacket.CaptureInfo{Timestamp: at.Add(time.Duration(i) * time.Second), CaptureLength: len(frame), Length: len(frame)}
		if i == 1 {
			ci.Timestamp = at.Add(-time.Millisecond)
		}
		require.NoError(t, writer.WritePacket(ci, frame))
		physical = append(physical, tcpReplayRecord{frame, ci})
	}
	return physical, inherited, coalesced
}

func TestHuntVoIPFileReplayTCPOriginalsRelayRefusesUndelegatedOrigin(t *testing.T) {
	const relayID = "tcp-relay"
	dir := t.TempDir()
	input := filepath.Join(dir, "input.pcap")
	writeTCPReplayFixture(t, input, false)
	trust, ids := fragmentRelayTrust(t, tcpReplayHunter, tcpReplayCentral, relayID)
	config := fragmentRelayNodeConfig(dir, trust, tcpReplayCentral, ids[tcpReplayCentral])
	config.RelayOrigins = map[string][]string{relayID: {"authorized-source"}}
	central, err := processor.New(config)
	require.NoError(t, err)
	startVoIPReplayProcessor(t, central)
	relays, upstream := startFragmentReplayRelays(t, dir, trust, tcpReplayHunter, central.ListenAddr(), ids, []string{relayID})
	requireTCPReplayRefusal(t, upstream, input, trust, ids[tcpReplayHunter], "relay is not delegated this capture origin")
	assertNoTCPReplayProducts(t, central, relays[0].node)
}

func TestHuntVoIPFileReplayTCPOriginalsRelayRefusesIncompatibleProfile(t *testing.T) {
	const relayID = "tcp-relay"
	dir := t.TempDir()
	input := filepath.Join(dir, "input.pcap")
	writeTCPReplayFixture(t, input, false)
	trust, ids := fragmentRelayTrust(t, tcpReplayHunter, tcpReplayCentral, relayID)
	central, peer := startLegacyTCPReplayProcessor(t, trust, ids[tcpReplayCentral])
	relays, upstream := startFragmentReplayRelays(t, dir, trust, tcpReplayHunter, central, ids, []string{relayID})
	select {
	case <-peer.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not establish the ordinary upstream packet stream")
	}
	require.Eventually(t, func() bool {
		status, err := relays[0].node.GetHunterStatus(t.Context(), &management.StatusRequest{})
		route := status.GetProcessorStats().GetUpstreamRoute()
		return err == nil && route.GetConnected() && route.GetUpstreamProcessorId() == tcpReplayCentral
	}, time.Second, time.Millisecond, "relay did not publish the compatible base packet route")
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, peer.offer.Load())
	requireTCPReplayRefusal(t, upstream, input, trust, ids[tcpReplayHunter], packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	require.Zero(t, peer.replayOpens.Load(), "unsupported routes must not open file replay upstream")
	require.Zero(t, peer.payloads.Load())
	assertNoTCPReplayProducts(t, relays[0].node)
}

type legacyTCPReplayProcessor struct {
	management.UnimplementedManagementServiceServer
	data.UnimplementedRelayDataServiceServer
	data.UnimplementedReliablePacketServiceServer
	ready          chan struct{}
	offlineVersion uint32
	offer          atomic.Uint32
	reliableOffer  atomic.Uint32
	replayOpens    atomic.Uint64
	reliableOpens  atomic.Uint64
	payloads       atomic.Uint64
}

func (p *legacyTCPReplayProcessor) RegisterProcessor(_ context.Context, req *management.ProcessorRegistration) (*management.ProcessorRegistrationResponse, error) {
	p.offer.Store(req.GetOfflineTcpOriginalsVersion())
	p.reliableOffer.Store(req.GetReliableOfflineTcpOriginalsVersion())
	return &management.ProcessorRegistrationResponse{
		Accepted: true, UpstreamProcessorId: tcpReplayCentral, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
		RawRelayVersion: 1, RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile,
		OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion, BestEffortReplayRelayVersion: packetwire.BestEffortReplayRelayVersion,
		OfflineTcpOriginalsVersion:      p.offlineVersion,
		PacketStreamRegistrationVersion: streamregistration.Version, PacketStreamGeneration: make([]byte, streamregistration.GenerationSize),
	}, nil
}

func (p *legacyTCPReplayProcessor) StreamReliablePackets(data.ReliablePacketService_StreamReliablePacketsServer) error {
	p.reliableOpens.Add(1)
	return status.Error(codes.Unimplemented, "legacy TCP test peer")
}

func (p *legacyTCPReplayProcessor) StreamRelayPackets(stream data.RelayDataService_StreamRelayPacketsServer) error {
	open, err := stream.Recv()
	if err != nil {
		return err
	}
	if open.GetBestEffortReplayOpen() != nil {
		p.replayOpens.Add(1)
		return status.Error(codes.FailedPrecondition, "unexpected file replay stream")
	}
	if open.GetBatch() != nil {
		p.payloads.Add(1)
		return status.Error(codes.InvalidArgument, "unexpected payload before relay open")
	}
	if err := streamregistration.Packet.ValidateOpen(stream.Context(), make([]byte, streamregistration.GenerationSize)); err != nil {
		return err
	}
	if err := stream.SendHeader(streamregistration.Packet.Confirmation(stream.Context())); err != nil {
		return err
	}
	if err := stream.Send(&data.StreamControl{RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile}); err != nil {
		return err
	}
	select {
	case p.ready <- struct{}{}:
	default:
	}
	for {
		message, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if message.GetBatch() != nil {
			p.payloads.Add(1)
		}
	}
}

func startLegacyTCPReplayProcessor(t *testing.T, trust string, identity fragmentRelayIdentity) (string, *legacyTCPReplayProcessor) {
	t.Helper()
	return startLegacyTCPReplayProcessorWithProfile(t, trust, identity, 0)
}

func startLegacyTCPReplayProcessorWithProfile(t *testing.T, trust string, identity fragmentRelayIdentity, offlineVersion uint32) (string, *legacyTCPReplayProcessor) {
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
	peer := &legacyTCPReplayProcessor{ready: make(chan struct{}, 1), offlineVersion: offlineVersion}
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

func TestHuntVoIPReliableTCPOriginalsRelayRefusalPreservesPendingRecords(t *testing.T) {
	for _, scenario := range []struct {
		name       string
		legacy     bool
		diagnostic string
	}{
		{"missing capability", true, packetwire.ErrOfflineTCPOriginalsUnsupported.Error()},
		{"undelegated origin", false, "reliable raw relay origin delegation rejected"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			const relayID = "tcp-relay"
			dir := t.TempDir()
			input := filepath.Join(dir, "pending.pcap")
			trust, ids := fragmentRelayTrust(t, tcpReplayHunter, tcpReplayCentral, relayID)
			spoolConfig := initializeCentralFragmentOrigin(t, dir, tcpReplayHunter, tcpReplayCentral, ids[tcpReplayCentral].cert)
			assigned := seedReliableTCPReplay(t, spoolConfig, input)
			digest, err := packetreceipt.BatchDigest(assigned)
			require.NoError(t, err)

			var upstream string
			var legacy *legacyTCPReplayProcessor
			var terminal *processor.Processor
			var joinTerminal func()
			var terminalConfig processor.Config
			if scenario.legacy {
				upstream, legacy = startLegacyTCPReplayProcessor(t, trust, ids[tcpReplayCentral])
			} else {
				terminalConfig = fragmentRelayNodeConfig(dir, trust, tcpReplayCentral, ids[tcpReplayCentral])
				terminalConfig.PacketCustody = terminalFragmentStore(t, dir, tcpReplayCentral, ids[tcpReplayCentral])
				terminalConfig.RelayOrigins = map[string][]string{relayID: {"only-other-origin"}}
				terminal, err = processor.New(terminalConfig)
				require.NoError(t, err)
				joinTerminal = startVoIPReplayProcessor(t, terminal)
				upstream = terminal.ListenAddr()
			}
			relays, address := startFragmentReplayRelays(t, dir, trust, tcpReplayHunter, upstream, ids, []string{relayID})
			require.Eventually(t, func() bool {
				reply, err := relays[0].node.GetHunterStatus(t.Context(), &management.StatusRequest{})
				route := reply.GetProcessorStats().GetUpstreamRoute()
				return err == nil && route.GetConnected() && route.GetUpstreamProcessorId() == tcpReplayCentral
			}, 5*time.Second, time.Millisecond)
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			hunter := ids[tcpReplayHunter]
			child := voipFileReplayCommand(ctx, tcpReplayHunter, address, input, hunter.cert, hunter.key, 1,
				"--tls-ca="+trust, "--packet-delivery-profile=reliable", "--packet-ack-scope=central",
				"--shutdown-drain-timeout-ms=200", "--shutdown-timeout-ms=2000")
			log := interruptReplayOnRefusal(t, ctx, cancel, child, scenario.diagnostic)
			require.NotContains(t, log, "Hunter started successfully")
			assertNoTCPReplayProducts(t, relays[0].node)
			if legacy != nil {
				require.Equal(t, packetwire.OfflineTCPOriginalsVersion, legacy.reliableOffer.Load())
				require.Zero(t, legacy.reliableOpens.Load())
				require.Zero(t, legacy.payloads.Load())
			}
			relays[0].join()
			if terminal != nil {
				assertNoTCPReplayProducts(t, terminal)
				joinTerminal()
				store, err := packetreceipt.Open(terminalConfig.PacketCustody.Store)
				require.NoError(t, err)
				defer func() { require.NoError(t, store.Close()) }()
				require.Zero(t, store.OfflineTCPOriginalsVersion())
				require.Zero(t, store.Stats().HistoryRecords)
			}
			spool, err := packetspool.Open(spoolConfig)
			require.NoError(t, err)
			defer func() { require.NoError(t, spool.Close()) }()
			require.EqualValues(t, 1, spool.Status().LastSequence)
			require.Zero(t, spool.Status().AckedSequence)
			retained, err := spool.BatchesAfter(0, 2)
			require.NoError(t, err)
			require.Len(t, retained, 1)
			require.Len(t, retained[0].Packets[0].GetOfflineTcpOriginals().GetRecords(), 2)
			actual, err := packetreceipt.BatchDigest(retained[0])
			require.NoError(t, err)
			require.Equal(t, digest, actual)
		})
	}
}

func seedReliableTCPReplay(t *testing.T, config packetspool.Config, path string) *data.PacketBatch {
	t.Helper()
	const message = "OPTIONS sip:receiver.example.invalid SIP/2.0\r\nCall-ID: pending-tcp\r\nCSeq: 13 OPTIONS\r\nContent-Length: 0\r\n\r\n"
	const cut = 30
	first := replayTCPEthernetFrame(t, false, 100, []byte(message[:cut]))
	last := replayTCPEthernetFrame(t, false, 100+cut, []byte(message[cut:]))
	logical := replayTCPEthernetFrame(t, false, 100, []byte(message))
	info := func(frame []byte, at time.Time) gopacket.CaptureInfo {
		return gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame)}
	}
	firstInfo, lastInfo := info(first, time.Unix(1_700_000_000, 1)), info(last, time.Unix(1_700_000_000, 2))
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, writer.WritePacket(firstInfo, first))
	require.NoError(t, writer.WritePacket(lastInfo, last))
	require.NoError(t, file.Close())
	sidecar, err := packetwire.OfflineProvenanceToProto(packetwire.OfflineProvenance{
		CaptureEpoch: "retained-file", ObservationTime: lastInfo.Timestamp, ObservationTimeKnown: true, Representation: packetwire.OfflineDerivedRepresentative,
		Packet: offline.PacketProvenance{
			SourcePath: path, PhysicalOrdinal: 1, LogicalSequence: 1, Derived: true,
			Context: offline.CaptureContext{Format: offline.CaptureFormatPCAP, ByteOrder: offline.CaptureLittleEndian,
				LinkType: uint32(layers.LinkTypeEthernet), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9},
			OriginalLinkType: layers.LinkTypeEthernet, EffectiveLinkType: layers.LinkTypeEthernet,
			OriginalCapture: lastInfo, EffectiveCapture: info(logical, lastInfo.Timestamp),
		},
	})
	require.NoError(t, err)
	packet := &data.CapturedPacket{Data: logical, LinkType: uint32(layers.LinkTypeEthernet), TimestampNs: lastInfo.Timestamp.UnixNano(),
		CaptureLength: uint32(len(logical)), OriginalLength: uint32(len(logical)), OfflineProvenance: sidecar,
		Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "pending-tcp", Method: "OPTIONS", CseqMethod: "OPTIONS", CseqNumber: 13}},
	}
	originals := make([]*packetview.OriginalRecord, 0, 2)
	for i, frame := range [][]byte{first, last} {
		original, err := packetview.NewOriginalRecord(frame, layers.LinkTypeEthernet, []gopacket.CaptureInfo{firstInfo, lastInfo}[i], packetview.Recipe{Version: packetview.Version})
		require.NoError(t, err)
		originals = append(originals, original)
	}
	packet.OfflineTcpOriginals, err = packetwire.BorrowOfflineTCPOriginals(packet, originals, []uint64{0, 1})
	require.NoError(t, err)
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	defer func() { require.NoError(t, spool.Close()) }()
	require.NoError(t, spool.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion))
	result, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{packet}})
	require.NoError(t, err)
	require.True(t, result.Stored)
	return result.Batch
}

func requireTCPReplayRefusal(t *testing.T, address, input, trust string, hunter fragmentRelayIdentity, diagnostic string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	child := voipFileReplayCommand(ctx, tcpReplayHunter, address, input, hunter.cert, hunter.key, 2,
		"--tls-ca="+trust, "--packet-delivery-profile=best-effort", "--preserve-tcp-originals",
		"--shutdown-drain-timeout-ms=200", "--shutdown-timeout-ms=2000")
	log := interruptReplayOnRefusal(t, ctx, cancel, child, diagnostic)
	require.NotContains(t, log, "Hunter started successfully")
	require.NotContains(t, log, "Offline fragment diagnostics")
}

func assertNoTCPReplayProducts(t *testing.T, nodes ...*processor.Processor) {
	t.Helper()
	for _, node := range nodes {
		status, err := node.GetHunterStatus(t.Context(), &management.StatusRequest{})
		require.NoError(t, err)
		require.Empty(t, status.GetProcessorStats().GetPacketBatchReports().GetReports())
		require.Zero(t, node.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	}
}

func replayTCPEthernetFrame(t *testing.T, ipv6 bool, sequence uint32, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	tcp := &layers.TCP{SrcPort: 5060, DstPort: 5060, Seq: sequence, ACK: true, PSH: true, Window: 1024}
	var network gopacket.SerializableLayer
	if ipv6 {
		ip := &layers.IPv6{Version: 6, NextHeader: layers.IPProtocolTCP, HopLimit: 64, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		network, eth.EthernetType = ip, layers.EthernetTypeIPv6
	} else {
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("192.0.2.2")}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		network = ip
	}
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, network, tcp, gopacket.Payload(payload)))
	return buffer.Bytes()
}

func checkForwardedTCPRecords(t *testing.T, path string, physical []tcpReplayRecord, inherited, coalesced []byte) int {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	r, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, r.LinkType())
	for i := 0; ; i++ {
		frame, ci, err := r.ReadPacketData()
		if err == io.EOF {
			require.Zero(t, i%4, "truncated accepted pass in %s", path)
			return i / 4
		}
		require.NoError(t, err)
		index := i % 4
		require.Equal(t, physical[index].info.Timestamp.UnixNano(), ci.Timestamp.UnixNano())
		switch index {
		case 0, 1:
			require.Equal(t, physical[index].data, frame)
			require.Equal(t, physical[index].info.CaptureLength, ci.CaptureLength)
			require.Equal(t, physical[index].info.Length, ci.Length)
		case 2, 3:
			packet := gopacket.NewPacket(frame, r.LinkType(), gopacket.Default)
			require.Nil(t, packet.ErrorLayer())
			tcp, ok := packet.TransportLayer().(*layers.TCP)
			require.True(t, ok)
			require.Equal(t, [][]byte{inherited, coalesced}[index-2], tcp.Payload)
			require.NotEqual(t, physical[index].data, frame, "the output must be synthesized when a whole frame cannot be exported")
			require.False(t, bytes.Contains(frame, []byte("excluded-neighbor")))
			require.Equal(t, len(frame), ci.CaptureLength)
			require.Equal(t, len(frame), ci.Length)
		}
	}
}
