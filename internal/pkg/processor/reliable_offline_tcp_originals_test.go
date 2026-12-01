//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	pcapwriter "github.com/endorses/lippycat/internal/pkg/processor/pcap"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestReliableOfflineTCPOriginalsRejectsRegistrationWithoutTerminalCustody(t *testing.T) {
	const edge = "edge.example.test"
	p := newPacketReplayIngressProcessor()
	peer := replayPeerContext(t.Context(), edge, "verified-edge")
	offer := &management.HunterRegistration{
		HunterId: edge, PacketStreamRegistrationVersion: streamregistration.Version,
		PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		ReliableOfflineTcpOriginals: true,
	}
	_, err := p.RegisterHunter(peer, offer)
	require.Equal(t, codes.InvalidArgument, status.Code(err), "reliable intent requires a concrete version")
	offer.OfflineTcpOriginalsVersion = packetwire.OfflineTCPOriginalsVersion
	_, err = p.RegisterHunter(t.Context(), offer)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	_, err = p.RegisterHunter(peer, offer)
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "best-effort ability does not grant durable custody")
}

func TestReliableOfflineTCPOriginalsCustodyRecoversAndJoinsRetirement(t *testing.T) {
	const edge, destination = "edge", "terminal"
	pki := newRelayTestPKI(t)
	terminalPair, cert, key := pki.identity(t, destination)
	edgePair, _, _ := pki.identity(t, edge)
	dir := t.TempDir()
	store := packetreceipt.StoreConfig{Directory: filepath.Join(dir, "store"), DestinationID: destination, Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 16384, MaxRecords: 8, MaxSessions: 4, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(store))
	callPCAP := DefaultPcapWriterConfig()
	callPCAP.Enabled, callPCAP.OutputDir, callPCAP.FilePattern = true, filepath.Join(dir, "calls"), "{callid}.pcap"
	config := Config{ProcessorID: destination, ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: cert, TLSKeyFile: key, TLSCAFile: pki.caFile,
		PcapWriterConfig: callPCAP, PacketCustody: PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: destination, SigningCertificate: cert, SigningKey: key}}
	p, err := newTestProcessor(t, config)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	connect := func(processor *Processor) *grpc.ClientConn {
		t.Helper()
		address := serveRelayTestProcessor(t, processor, terminalPair, pki.pool)
		conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{edgePair}, RootCAs: pki.pool,
		})))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close()) })
		return conn
	}
	conn := connect(p)
	mgr, client := management.NewManagementServiceClient(conn), data.NewReliablePacketServiceClient(conn)
	verifier, err := packetreceipt.LoadVerifier(destination, cert)
	require.NoError(t, err)
	id := &data.RawPacketIdentity{SourceId: edge, ProducerSessionId: "sender", CaptureEpoch: "transport", DestinationId: destination, AckScope: "central"}
	tcpBatch, physical := reliableOfflineTCPExample(t, id)
	offer := &management.HunterRegistration{
		HunterId: edge, RawLinkTypeBits: 32, PacketViewProfile: 1, OfflineProvenanceVersion: 1,
		PacketStreamRegistrationVersion: streamregistration.Version,
	}
	register := func() context.Context {
		t.Helper()
		response, err := mgr.RegisterHunter(ctx, offer)
		require.NoError(t, err)
		require.True(t, response.Accepted)
		require.Equal(t, offer.OfflineTcpOriginalsVersion, response.OfflineTcpOriginalsVersion)
		return streamregistration.Packet.WithGeneration(ctx, response.PacketStreamGeneration)
	}
	open := &data.ReliablePacketMessage{Identity: id, ProtocolVersion: packetreceipt.ProtocolVersion, RawLinkTypeBits: 32, PacketViewProfile: 1, SessionRetirementVersion: 1, OfflineProvenanceVersion: 1}
	openStream := func(registered context.Context, requested *data.ReliablePacketMessage) data.ReliablePacketService_StreamReliablePacketsClient {
		t.Helper()
		stream, err := client.StreamReliablePackets(registered)
		require.NoError(t, err)
		require.NoError(t, stream.Send(requested))
		return stream
	}
	admit := func(registered context.Context) data.ReliablePacketService_StreamReliablePacketsClient {
		t.Helper()
		stream := openStream(registered, open)
		ready, err := stream.Recv()
		require.NoError(t, err)
		require.NoError(t, verifier.Verify(ready.Receipt, id, nil))
		require.Zero(t, ready.Receipt.Sequence)
		require.Equal(t, open.OfflineTcpOriginalsVersion, ready.OfflineTcpOriginalsVersion)
		require.Equal(t, open.FragmentOriginalsVersion, ready.FragmentOriginalsVersion)
		require.Equal(t, open.LiveFragmentOriginalsVersion, ready.LiveFragmentOriginalsVersion)
		require.Empty(t, ready.LearnedEvidenceVersions)
		return stream
	}
	message := &data.ReliablePacketMessage{Identity: id, ProtocolVersion: packetreceipt.ProtocolVersion, Batch: tcpBatch}
	legacy := register()
	stream := admit(legacy)
	require.NoError(t, stream.Send(message))
	_, err = stream.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "file provenance alone cannot admit TCP SIP groups")
	require.Zero(t, p.packetCustody.store.OfflineTCPOriginalsVersion())

	offer.ReliableOfflineTcpOriginals, offer.OfflineTcpOriginalsVersion = true, packetwire.OfflineTCPOriginalsVersion
	offer.ReliableFragmentReplay, offer.FragmentOriginalsVersion, offer.FragmentViewRecipeVersion = true, 1, 1
	offer.ReliableLiveFragmentCapture, offer.LiveFragmentOriginalsVersion = true, 1
	registered := register()
	open.FragmentOriginalsVersion, open.FragmentViewRecipeVersion, open.LiveFragmentOriginalsVersion = 1, 1, 1
	_, err = openStream(registered, open).Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "open must match the pinned TCP SIP version")
	require.Zero(t, p.packetCustody.store.OfflineTCPOriginalsVersion())
	open.OfflineTcpOriginalsVersion = offer.OfflineTcpOriginalsVersion
	for _, tc := range []struct {
		code   codes.Code
		mutate func(*data.ReliablePacketMessage)
	}{
		{codes.FailedPrecondition, func(open *data.ReliablePacketMessage) { open.LearnedEvidenceVersions = []uint32{1} }},
		{codes.PermissionDenied, func(open *data.ReliablePacketMessage) { open.RelayId = "relay" }},
		{codes.FailedPrecondition, func(open *data.ReliablePacketMessage) { open.Identity.DestinationId = "upstream" }},
	} {
		wrong := proto.CloneOf(open)
		tc.mutate(wrong)
		_, err := openStream(registered, wrong).Recv()
		require.Equal(t, tc.code, status.Code(err))
	}
	require.Zero(t, p.packetCustody.store.OfflineTCPOriginalsVersion())

	fileIP, _ := fragmentReplayExample(t, &data.PacketBatch{HunterId: edge, ProducerSessionId: id.ProducerSessionId, CaptureEpoch: id.CaptureEpoch}, 1)
	fileIP.Sequence = 2
	fileFacts := fileIP.Packets[0].OfflineProvenance
	tcpFacts := tcpBatch.Packets[0].OfflineProvenance
	fileFacts.CaptureEpoch, fileFacts.ArgumentIndex = tcpFacts.CaptureEpoch, 1
	fileFacts.LogicalSequence, fileFacts.ObservationTime = tcpFacts.LogicalSequence+1, tcpFacts.ObservationTime
	liveIP, _ := liveFragmentFixture(t, edge, 1)
	liveIP.ProducerSessionId, liveIP.CaptureEpoch, liveIP.Sequence = id.ProducerSessionId, id.CaptureEpoch, 3
	ordinary := proto.CloneOf(tcpBatch)
	ordinary.Sequence = 4
	ordinary.Packets[0].OfflineTcpOriginals, ordinary.Packets[0].OfflineProvenance, ordinary.Packets[0].Metadata = nil, nil, nil
	liPolicy, err := proto.Marshal(&management.SignedPolicySnapshot{Snapshot: &management.PolicySnapshot{OwnerKind: "li"}})
	require.NoError(t, err)
	for _, tc := range []struct {
		code   codes.Code
		mutate func(*data.ReliablePacketMessage)
	}{
		{codes.InvalidArgument, func(m *data.ReliablePacketMessage) {
			record := m.Batch.Packets[0].OfflineTcpOriginals.Records[0]
			record.Data[len(record.Data)-1] ^= 0xff
		}},
		{codes.InvalidArgument, func(m *data.ReliablePacketMessage) {
			m.Batch.Packets = append(m.Batch.Packets, fileIP.Packets[0])
		}},
		{codes.InvalidArgument, func(m *data.ReliablePacketMessage) {
			m.Batch.Packets = append(m.Batch.Packets, liveIP.Packets[0])
		}},
		{codes.InvalidArgument, func(m *data.ReliablePacketMessage) { m.OfflineTcpOriginalsVersion = 1 }},
		{codes.FailedPrecondition, func(m *data.ReliablePacketMessage) { m.CurrentCapture = true }},
		{codes.PermissionDenied, func(m *data.ReliablePacketMessage) { m.Batch.SignedCapturePolicy = liPolicy }},
	} {
		stream = admit(registered)
		bad := proto.CloneOf(message)
		tc.mutate(bad)
		require.NoError(t, stream.Send(bad))
		_, err := stream.Recv()
		require.Equal(t, tc.code, status.Code(err))
		require.Zero(t, p.packetCustody.store.Stats().PendingRecords)
		require.Zero(t, p.hunterManager.GetAll(edge)[0].PacketsReceived)
	}
	stream = admit(registered)
	var prior *data.RawPacketReceipt
	for _, batch := range []*data.PacketBatch{tcpBatch, fileIP, liveIP, ordinary} {
		require.NoError(t, stream.Send(&data.ReliablePacketMessage{Identity: id, ProtocolVersion: packetreceipt.ProtocolVersion, Batch: batch}))
		accepted, err := stream.Recv()
		require.NoError(t, err)
		require.NoError(t, verifier.Verify(accepted.Receipt, id, batch))
		require.Zero(t, accepted.OfflineTcpOriginalsVersion)
		if batch == tcpBatch {
			prior = accepted.Receipt
			require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, p.packetBatchReports().GetReports()[0].GetReplay())
		}
	}
	require.EqualValues(t, 4, p.hunterManager.GetAll(edge)[0].PacketsReceived)
	require.NoError(t, stream.CloseSend())
	_, err = stream.Recv()
	require.ErrorIs(t, err, io.EOF)
	require.NoError(t, p.Shutdown())

	p, err = newTestProcessor(t, config)
	require.NoError(t, err)
	require.EqualValues(t, packetwire.OfflineTCPOriginalsVersion, p.packetCustody.store.OfflineTCPOriginalsVersion())
	conn = connect(p)
	mgr, client = management.NewManagementServiceClient(conn), data.NewReliablePacketServiceClient(conn)
	stream = admit(register())
	require.NoError(t, stream.Send(message))
	duplicate, err := stream.Recv()
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(duplicate.Receipt, id, tcpBatch))
	require.True(t, proto.Equal(prior, duplicate.Receipt))
	pending, err := p.packetCustody.store.Pending(4)
	require.NoError(t, err)
	require.Len(t, pending, 4)
	require.True(t, proto.Equal(tcpBatch, pending[0].Batch))
	decoded, err := p.packetCustody.decodePending(pending[0].Batch)
	require.NoError(t, err)
	require.True(t, decoded.HistoricalReplay)
	require.Len(t, decoded.Envelopes[0].TCPOriginals, 2)
	path := filepath.Join(dir, "terminal.pcap")
	p.pcapWriter, err = pcapwriter.NewWriter(path)
	require.NoError(t, err)
	p.pcapWriter.Start(ctx)
	p.startPacketCustody(ctx)
	require.NoError(t, stream.Send(rawRetirementRequest(id)))
	retired, err := stream.Recv()
	require.NoError(t, err)
	require.True(t, retired.Receipt.Retired)
	require.EqualValues(t, packetreceipt.SessionRetirementVersion, retired.Receipt.SessionRetirementVersion)
	require.NoError(t, verifier.Verify(retired.Receipt, id, nil))
	require.Zero(t, retired.OfflineTcpOriginalsVersion)
	require.Zero(t, p.packetCustody.store.Stats().PendingRecords)
	require.EqualValues(t, 4, p.packetsReceived.Load())
	files, err := filepath.Glob(filepath.Join(callPCAP.OutputDir, "*.pcap"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	assertLiveTCPPCAP(t, files[0], physical)
	for _, record := range fileIP.Packets[0].OfflineFragmentOriginals.Records {
		physical = append(physical, &data.LiveTCPRecord{Data: record.Data, Capture: record.Capture})
	}
	for _, record := range liveIP.Packets[0].LiveFragmentOriginals.Records {
		physical = append(physical, &data.LiveTCPRecord{Data: record.Data, Capture: record.Capture})
	}
	legacyPacket := ordinary.Packets[0]
	timestamp := time.Unix(0, legacyPacket.TimestampNs)
	physical = append(physical, &data.LiveTCPRecord{Data: legacyPacket.Data, Capture: &data.OfflineCaptureInfo{
		CaptureLength: legacyPacket.CaptureLength, OriginalLength: legacyPacket.OriginalLength,
		Timestamp: &data.OfflineCaptureTime{Seconds: timestamp.Unix(), Nanoseconds: uint32(timestamp.Nanosecond())},
	}})
	assertLiveTCPPCAP(t, path, physical)
}

func reliableOfflineTCPExample(t *testing.T, id *data.RawPacketIdentity) (*data.PacketBatch, []*data.LiveTCPRecord) {
	t.Helper()
	batch := liveTCPOriginalsFixture(t, id.SourceId)
	batch.ProducerSessionId, batch.CaptureEpoch = id.ProducerSessionId, id.CaptureEpoch
	packet := batch.Packets[0]
	physical := packet.LiveTcpOriginals
	packet.LiveTcpOriginals = nil
	packet.InterfaceIndex = 0
	packet.OfflineTcpOriginals = &data.OfflineTCPOriginals{Version: packetwire.OfflineTCPOriginalsVersion}
	for _, record := range physical.Records {
		record.Capture.InterfaceIndex = 0
		packet.OfflineTcpOriginals.Records = append(packet.OfflineTcpOriginals.Records, &data.OfflineTCPRecord{
			Data: record.Data, Capture: record.Capture, PhysicalOrdinal: record.PhysicalOrdinal,
		})
	}
	completion := physical.Records[0]
	const link = uint32(layers.LinkTypeEthernet)
	packet.OfflineProvenance = &data.OfflinePacketProvenance{
		Version: packetwire.OfflineProvenanceVersion, InputFile: "tcp-sip.pcap", PhysicalOrdinal: completion.PhysicalOrdinal,
		LogicalSequence: 6, CaptureEpoch: "native-file", Derived: true, Representation: uint32(packetwire.OfflineDerivedRepresentative),
		Context:         &data.OfflineCaptureContext{Format: uint32(offline.CaptureFormatPCAP), ByteOrder: uint32(offline.CaptureLittleEndian), LinkType: link, Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9},
		OriginalCapture: completion.Capture, OriginalLinkType: link, EffectiveLinkType: link, ObservationTime: completion.Capture.Timestamp,
		EffectiveCapture: &data.OfflineCaptureInfo{Timestamp: completion.Capture.Timestamp, CaptureLength: packet.CaptureLength, OriginalLength: packet.OriginalLength, InterfaceIndex: packet.InterfaceIndex},
	}
	return batch, physical.Records
}
