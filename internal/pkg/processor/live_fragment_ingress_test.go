//go:build processor || tap || all

package processor

import (
	"strings"

	"context"
	"crypto/tls"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	pcapwriter "github.com/endorses/lippycat/internal/pkg/processor/pcap"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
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
	"google.golang.org/protobuf/proto"
)

func liveFragmentRequest(hunterID string) *management.HunterRegistration {
	return &management.HunterRegistration{HunterId: hunterID, RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile,
		PacketStreamRegistrationVersion: streamregistration.Version, LiveFragmentOriginalsVersion: packetwire.LiveFragmentOriginalsVersion}
}

func liveFragmentFixture(t *testing.T, edge string, recipe uint32) (*data.PacketBatch, [][]byte) {
	t.Helper()
	wire, originals := fragmentReplayExample(t, &data.PacketBatch{HunterId: edge, ProducerSessionId: "sender", CaptureEpoch: "delivery"}, recipe)
	setTestLiveFragmentOwner(t, wire)
	return wire, originals
}

func setTestLiveFragmentOwner(t *testing.T, wire *data.PacketBatch) {
	t.Helper()
	packet := wire.Packets[0]
	physical := packet.OfflineFragmentOriginals
	packet.LiveFragmentOriginals = &data.LiveFragmentOriginals{Version: 1, CaptureEpoch: "live-source", HandleIndex: 0, PolicyGeneration: 7,
		OriginalLinkType: packet.OfflineProvenance.OriginalLinkType, Records: physical.Records, ReassembledView: physical.ReassembledView}
	packet.InterfaceName, packet.OfflineProvenance, packet.OfflineFragmentOriginals = "port0", nil, nil
}

func TestLiveFragmentRegistrationRequiresOrdinaryAuthenticatedVersionedStream(t *testing.T) {
	const edge = "edge.example.test"
	p, _ := prepareReplayIngress(t, edge)
	ctx := replayPeerContext(t.Context(), edge, "registered")
	req := liveFragmentRequest(edge)
	register := func(ctx context.Context, req *management.HunterRegistration, code codes.Code) {
		t.Helper()
		response, err := p.RegisterHunter(ctx, req)
		require.Equal(t, code, status.Code(err))
		if code == codes.OK {
			require.EqualValues(t, 1, response.LiveFragmentOriginalsVersion)
			require.Len(t, response.PacketStreamGeneration, 32)
		}
	}
	register(t.Context(), req, codes.Unauthenticated)
	register(replayPeerContext(t.Context(), "other.example.test", "different"), req, codes.Unauthenticated)
	for _, mutate := range []func(*management.HunterRegistration){
		func(req *management.HunterRegistration) { req.LiveFragmentOriginalsVersion++ },
		func(req *management.HunterRegistration) { req.PacketStreamRegistrationVersion = 0 },
		func(req *management.HunterRegistration) { req.PacketViewProfile = 0 },
		func(req *management.HunterRegistration) { req.OfflineProvenanceVersion = 1 },
		func(req *management.HunterRegistration) { req.EventForwarding = sshNegotiationCaps(true, true, false) },
	} {
		changed := proto.CloneOf(req)
		mutate(changed)
		register(ctx, changed, codes.InvalidArgument)
	}
	p.upstreamManager = &upstream.Manager{}
	register(ctx, req, codes.FailedPrecondition)
	p.upstreamManager = nil
	p.config.LIEnabled = true
	register(ctx, req, codes.FailedPrecondition)
	p.config.LIEnabled = false
	register(ctx, req, codes.OK)
}

func TestLiveFragmentIngressMutualTLSWritesPhysicalGroups(t *testing.T) {
	const edge = "live-edge"
	for _, recipe := range []uint32{0, 1} {
		name := "IPv4"
		if recipe == 1 {
			name = "IPv6 VXLAN"
		}
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "live.pcap")
			p, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", WriteFile: out, MaxSubscribers: 1})
			require.NoError(t, err)
			p.pcapWriter, err = pcapwriter.NewWriter(out)
			require.NoError(t, err)
			p.pcapWriter.Start(t.Context())
			pki := newRelayTestPKI(t)
			central, _, _ := pki.identity(t, "central")
			address := serveRelayTestProcessor(t, p, central, pki.pool)
			connect := func() *grpc.ClientConn {
				t.Helper()
				pair, _, _ := pki.identity(t, edge)
				conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: pki.pool})))
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, conn.Close()) })
				return conn
			}
			conn := connect()
			client, mgmt := data.NewDataServiceClient(conn), management.NewManagementServiceClient(conn)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			wire, originals := liveFragmentFixture(t, edge, recipe)
			packet := wire.Packets[0]
			legacy, err := mgmt.RegisterHunter(ctx, &management.HunterRegistration{HunterId: edge, PacketViewProfile: 1, PacketStreamRegistrationVersion: 1})
			require.NoError(t, err)
			open := func(client data.DataServiceClient, registration *management.RegistrationResponse) data.DataService_StreamPacketsClient {
				t.Helper()
				streamCtx := streamregistration.Packet.WithGeneration(ctx, registration.PacketStreamGeneration)
				stream, err := client.StreamPackets(streamCtx)
				require.NoError(t, err)
				require.NoError(t, stream.Send(&data.PacketBatch{HunterId: edge, LearnedEvidenceVersions: []uint32{1}}))
				return stream
			}
			stream := open(client, legacy)
			ready, err := stream.Recv()
			require.NoError(t, err)
			require.Zero(t, ready.LiveFragmentOriginalsVersion)
			require.NoError(t, stream.Send(wire))
			_, err = stream.Recv()
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			require.Zero(t, p.hunterManager.GetAll(edge)[0].PacketsReceived)

			registration, err := mgmt.RegisterHunter(ctx, liveFragmentRequest(edge))
			require.NoError(t, err)
			require.EqualValues(t, 1, registration.LiveFragmentOriginalsVersion)
			foreign := open(data.NewDataServiceClient(connect()), registration)
			_, err = foreign.Recv()
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			admit := func() data.DataService_StreamPacketsClient {
				t.Helper()
				stream := open(client, registration)
				ready, err := stream.Recv()
				require.NoError(t, err)
				require.Equal(t, packetwire.LiveFragmentOriginalsVersion, ready.LiveFragmentOriginalsVersion)
				require.Zero(t, ready.OfflineProvenanceVersion)
				require.Empty(t, ready.LearnedEvidenceVersions)
				return stream
			}
			stale := admit()
			registration, err = mgmt.RegisterHunter(ctx, liveFragmentRequest(edge))
			require.NoError(t, err)
			_, err = stale.Recv()
			require.Equal(t, codes.Aborted, status.Code(err))

			liPolicy, err := proto.Marshal(&management.SignedPolicySnapshot{Snapshot: &management.PolicySnapshot{OwnerKind: "li"}})
			require.NoError(t, err)
			for _, refused := range []struct {
				code   codes.Code
				mutate func(*data.PacketBatch)
			}{
				{codes.InvalidArgument, func(b *data.PacketBatch) {
					b.Packets[0].LiveFragmentOriginals.Records[0].Data[len(originals[0])-1] ^= 0xff
				}},
				{codes.PermissionDenied, func(b *data.PacketBatch) { b.SignedCapturePolicy = liPolicy }},
				{codes.FailedPrecondition, func(b *data.PacketBatch) { b.Packets[0].CaptureSelectionProof = []byte("claim") }},
				{codes.FailedPrecondition, func(b *data.PacketBatch) { b.LearnedEvidenceVersions = []uint32{1} }},
			} {
				bad := proto.CloneOf(wire)
				refused.mutate(bad)
				stream = admit()
				require.NoError(t, stream.Send(bad))
				_, err = stream.Recv()
				require.Equal(t, refused.code, status.Code(err))
				require.Zero(t, p.hunterManager.GetAll(edge)[0].PacketsReceived)
			}

			subscriber, err := client.SubscribePackets(ctx, &data.SubscribeRequest{ClientId: "no-groups", PacketViewProfile: 1, OfflineProvenanceVersion: 1})
			require.NoError(t, err)
			require.Eventually(t, func() bool { return p.subscriberManager.Count() == 1 }, time.Second, time.Millisecond)
			decoded, err := source.FromProtoBatchWithLiveFragmentOriginalsE(wire)
			require.NoError(t, err)
			scope := decoded.Envelopes[0].Source.ObservationScope
			require.Equal(t, edge, scope.NodeID())
			require.Equal(t, "live-source", scope.CaptureEpoch())
			require.Equal(t, "port0", scope.InterfaceName())
			handle, known := scope.LiveHandleIndex()
			require.True(t, known)
			require.Zero(t, handle)
			if recipe == 1 {
				path, known := scope.Encapsulation()
				require.True(t, known)
				require.Len(t, path, 1)
				_, _, vni, ok := path[0].VXLAN()
				require.True(t, ok)
				require.EqualValues(t, 17, vni)
			}
			ordinary := proto.CloneOf(packet)
			ordinary.LiveFragmentOriginals = nil
			ordinary.TimestampNs++
			wire.Packets = append(wire.Packets, ordinary)
			stream = admit()
			require.NoError(t, stream.Send(wire))
			ack, err := stream.Recv()
			require.NoError(t, err)
			require.Equal(t, wire.Sequence, ack.AckSequence)
			require.Zero(t, ack.LiveFragmentOriginalsVersion)
			require.EqualValues(t, 2, p.hunterManager.GetAll(edge)[0].PacketsReceived, "a physical group and an ordinary packet are each one product")
			require.EqualValues(t, 2, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
			_, err = subscriber.Recv()
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			require.ErrorContains(t, err, packetwire.ErrLiveFragmentOriginalsUnsupported.Error())
			require.NoError(t, stream.CloseSend())
			_, err = stream.Recv()
			require.ErrorContains(t, err, io.EOF.Error())

			f, err := os.Open(out)
			require.NoError(t, err)
			defer func() { require.NoError(t, f.Close()) }()
			reader, err := pcapgo.NewReader(f)
			require.NoError(t, err)
			require.Equal(t, layers.LinkType(packet.LiveFragmentOriginals.OriginalLinkType), reader.LinkType())
			for i, original := range originals {
				frame, info, err := reader.ReadPacketData()
				require.NoError(t, err)
				require.Equal(t, original, frame)
				require.Equal(t, len(original)+i, info.Length)
				require.Equal(t, len(original), info.CaptureLength)
				require.Equal(t, time.Unix(100-int64(i), 37).UnixNano(), info.Timestamp.UnixNano())
			}
			frame, info, err := reader.ReadPacketData()
			require.NoError(t, err)
			require.Equal(t, ordinary.Data, frame)
			require.Equal(t, ordinary.TimestampNs, info.Timestamp.UnixNano())
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}

func TestLiveFragmentEventsKeepCheckedPhysicalScope(t *testing.T) {
	p := duplicateTestProcessor(t, false)
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindConn))
	require.NoError(t, p.eventDispatcher.Start(t.Context()))
	t.Cleanup(func() {
		p.eventRuntime.Close()
		require.NoError(t, p.eventDispatcher.Close(context.Background()))
	})
	wire, _ := liveFragmentFixture(t, "scope-edge", 1)
	for i := range uint32(2) {
		wire.Sequence = uint64(i + 1)
		wire.Packets[0].Metadata = &data.PacketMetadata{Protocol: "UDP", SrcIp: "192.0.2.3", DstIp: "192.0.2.4", SrcPort: 80, DstPort: 81, Transport: "udp"}
		wire.Packets[0].LiveFragmentOriginals.HandleIndex = i
		batch, err := source.FromProtoBatchWithLiveFragmentOriginalsE(wire)
		require.NoError(t, err)
		logical, err := batch.ToProcessingProtoBatchE()
		require.NoError(t, err)
		p.emitConsumerProtocolEvents(batch, logical.Packets)
	}
	p.eventRuntime.Close()
	require.NoError(t, p.eventDispatcher.Flush(t.Context()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	require.Len(t, sink.events, 2, "separate physical handles cannot share one flow lifecycle")
	seen := make(map[uint32]string)
	for _, event := range sink.events {
		conn, ok := event.(events.ConnEvent)
		require.True(t, ok)
		require.EqualValues(t, 2, conn.OriginPackets)
		require.EqualValues(t, 218, conn.OriginIPBytes, "two IPv6 headers and fragment headers plus the encapsulated datagram")
		require.EqualValues(t, 64, conn.OriginBytes, "inner UDP application payload only")
		require.Equal(t, time.Second, conn.Duration)
		require.True(t, time.Unix(99, 37).Equal(conn.Envelope().Timestamp))
		envelope := conn.Envelope()
		scope := envelope.Provenance.ObservationScope
		require.Equal(t, "live-source", scope.CaptureEpoch())
		handle, known := scope.LiveHandleIndex()
		require.True(t, known)
		path, known := scope.Encapsulation()
		require.True(t, known)
		require.Len(t, path, 1)
		_, _, vni, ok := path[0].VXLAN()
		require.True(t, ok)
		require.EqualValues(t, 17, vni)
		seen[handle] = envelope.UID
	}
	require.NotEmpty(t, seen[0])
	require.NotEmpty(t, seen[1])
	require.NotEqual(t, seen[0], seen[1])
}

func TestLiveUDPFragmentAccountingKeepsDNSLogical(t *testing.T) {
	p := duplicateTestProcessor(t, false)
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindConn, events.KindDNS))
	require.NoError(t, p.eventDispatcher.Start(t.Context()))
	t.Cleanup(func() { p.eventRuntime.Close(); require.NoError(t, p.eventDispatcher.Close(context.Background())) })
	name := strings.Repeat("x", 50) + ".example"
	dns := &layers.DNS{ID: 91, Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	var size int
	for _, response := range []bool{false, true} {
		dns.QR = response
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, dns))
		size = len(buffer.Bytes())
		frames := eventfixture.UDPFragmentFrames(t, false, 9, 53, buffer.Bytes())
		src, dst := "192.0.2.1", "192.0.2.2"
		if response {
			src, dst = dst, src
			for _, f := range frames {
				// Reversing the endpoint pair preserves both IP and UDP checksum sums.
				reverseTestIPv4Endpoints(f[14:])
			}
		}
		open := &data.PacketBatch{HunterId: "dns-edge", ProducerSessionId: "one", CaptureEpoch: "run"}
		wire := fragmentReplayWire(t, open, 0, layers.LinkTypeEthernet, [][]byte{frames[1], frames[0]})
		setTestLiveFragmentOwner(t, wire)
		packet := wire.Packets[0]
		packet.Metadata = &data.PacketMetadata{Protocol: "DNS", Transport: "udp", SrcIp: src, DstIp: dst, SrcPort: 53, DstPort: 53}
		if response {
			wire.Sequence++
			for _, record := range packet.LiveFragmentOriginals.Records {
				record.Capture.Timestamp.Seconds += 2
			}
			packet.TimestampNs += int64(2 * time.Second)
		}
		batch, err := source.FromProtoBatchWithLiveFragmentOriginalsE(wire)
		require.NoError(t, err)
		logical, err := batch.ToProcessingProtoBatchE()
		require.NoError(t, err)
		if !response {
			forged := proto.CloneOf(logical.Packets[0])
			forged.Metadata.DstPort++
			p.emitConsumerProtocolEvents(batch, []*data.CapturedPacket{forged})
			require.EqualValues(t, 0, p.eventRuntime.Stats().Observed)
			require.EqualValues(t, 1, p.eventRuntime.Stats().Invalid)
		}
		p.emitConsumerProtocolEvents(batch, logical.Packets)
	}
	require.EqualValues(t, 2, p.eventRuntime.Stats().Observed)
	p.eventRuntime.Close()
	require.NoError(t, p.eventDispatcher.Flush(t.Context()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	counts := map[bool]int{}
	var conns int
	for _, e := range sink.events {
		switch e := e.(type) {
		case events.DNSEvent:
			counts[e.IsResponse]++
			require.EqualValues(t, 91, e.TransactionID)
			require.Equal(t, name, e.Query)
			expected := time.Unix(99, 37)
			if e.IsResponse {
				expected = expected.Add(2 * time.Second)
			}
			require.True(t, expected.Equal(e.Envelope().Timestamp))
		case events.ConnEvent:
			conns++
			require.EqualValues(t, 2, e.OriginPackets)
			require.EqualValues(t, 2, e.ResponsePackets)
			require.EqualValues(t, size, e.OriginBytes)
			require.EqualValues(t, size, e.ResponseBytes)
			require.EqualValues(t, size+8+2*20, e.OriginIPBytes)
			require.EqualValues(t, size+8+2*20, e.ResponseIPBytes)
			require.Equal(t, 3*time.Second, e.Duration)
		}
	}
	require.Equal(t, map[bool]int{false: 1, true: 1}, counts)
	require.Equal(t, 1, conns)
}

func reverseTestIPv4Endpoints(ip []byte) {
	src, dst := [4]byte(ip[12:16]), [4]byte(ip[16:20])
	copy(ip[12:16], dst[:])
	copy(ip[16:20], src[:])
}

func TestLiveUDPFragmentUnprovenPayloadKeepsPartialLogicalConnection(t *testing.T) {
	p := duplicateTestProcessor(t, false)
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindConn))
	require.NoError(t, p.eventDispatcher.Start(t.Context()))
	t.Cleanup(func() { p.eventRuntime.Close(); require.NoError(t, p.eventDispatcher.Close(context.Background())) })
	for _, response := range []bool{false, true} {
		wire, _ := liveFragmentFixture(t, "partial-edge", 0)
		packet := wire.Packets[0]
		packet.MatchedFilterIds, packet.DirectMatchedFilterIds = nil, nil
		header := packet.LiveFragmentOriginals.Records[1].Data
		packet.Metadata = &data.PacketMetadata{Protocol: "UDP", Transport: "udp", SrcIp: "192.0.2.1", DstIp: "192.0.2.2", SrcPort: 80, DstPort: 81}
		if response {
			// Only the second direction needs the compatibility fallback.
			wire.Sequence++
			for _, f := range [][]byte{packet.Data, header, packet.LiveFragmentOriginals.Records[0].Data} {
				reverseTestIPv4Endpoints(f)
			}
			for _, f := range [][]byte{packet.Data, header} {
				f[21], f[23] = f[23], f[21]
				clear(f[24:26]) // UDP length absent on this offloaded IPv4 datagram.
			}
			packet.Metadata.SrcIp, packet.Metadata.DstIp = packet.Metadata.DstIp, packet.Metadata.SrcIp
			packet.Metadata.SrcPort, packet.Metadata.DstPort = 81, 80
		}
		batch, err := source.FromProtoBatchWithLiveFragmentOriginalsE(wire)
		require.NoError(t, err)
		logical, err := batch.ToProcessingProtoBatchE()
		require.NoError(t, err)
		p.emitConsumerProtocolEvents(batch, logical.Packets)
	}
	p.eventRuntime.Close()
	require.NoError(t, p.eventDispatcher.Flush(t.Context()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	require.Len(t, sink.events, 1)
	conn := sink.events[0].(events.ConnEvent)
	require.Equal(t, events.CaptureScopeFull, conn.Envelope().CaptureScope)
	require.True(t, conn.Envelope().Partial)
	require.EqualValues(t, 2, conn.OriginPackets)
	require.EqualValues(t, 56, conn.OriginIPBytes)
	require.EqualValues(t, 8, conn.OriginBytes)
	require.EqualValues(t, 1, conn.ResponsePackets)
	require.EqualValues(t, 36, conn.ResponseIPBytes)
	require.EqualValues(t, 8, conn.ResponseBytes)
}

func TestLiveUDPFragmentDuplicateClaimRetriesAfterContradictoryFlow(t *testing.T) {
	p := duplicateTestProcessor(t, true)
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindConn))
	require.NoError(t, p.eventDispatcher.Start(t.Context()))
	t.Cleanup(func() {
		p.eventRuntime.Close()
		require.NoError(t, p.eventDispatcher.Close(context.Background()))
	})
	template, _ := liveFragmentFixture(t, "edge-a", 0)
	packet := template.Packets[0]
	packet.InterfaceName = "mirror"
	completion := time.Now().Add(-time.Second)
	for i, record := range packet.LiveFragmentOriginals.Records {
		at := completion.Add(time.Duration(i+1-len(packet.LiveFragmentOriginals.Records)) * time.Millisecond)
		record.Capture.Timestamp.Seconds, record.Capture.Timestamp.Nanoseconds = at.Unix(), uint32(at.Nanosecond())
	}
	packet.TimestampNs = completion.UnixNano()
	observe := func(hunter string, dstPort uint32) {
		t.Helper()
		wire := proto.CloneOf(template)
		wire.HunterId = hunter
		wire.Packets[0].Metadata = &data.PacketMetadata{Protocol: "UDP", Transport: "udp", SrcIp: "192.0.2.1", DstIp: "192.0.2.2", SrcPort: 80, DstPort: dstPort}
		batch, err := source.FromProtoBatchWithLiveFragmentOriginalsE(wire)
		require.NoError(t, err)
		batch.MediaSourceTrusted = true
		logical, err := batch.ToProcessingProtoBatchE()
		require.NoError(t, err)
		p.emitConsumerProtocolEvents(batch, logical.Packets)
	}

	observe("edge-a", 82)
	stats := p.packetDuplicates.Stats()
	require.EqualValues(t, 1, stats.Aborts)
	require.Zero(t, stats.Entries)
	require.Zero(t, p.eventRuntime.Stats().Observed)
	require.EqualValues(t, 1, p.eventRuntime.Stats().Invalid)

	observe("edge-a", 81)
	stats = p.packetDuplicates.Stats()
	require.EqualValues(t, 2, stats.Claims)
	require.EqualValues(t, 1, stats.Commits)
	require.EqualValues(t, 1, p.eventRuntime.Stats().Observed)

	observe("edge-b", 81)
	stats = p.packetDuplicates.Stats()
	require.EqualValues(t, 3, stats.Attempts)
	require.EqualValues(t, 1, stats.Duplicates)
	require.EqualValues(t, 1, p.eventRuntime.Stats().Observed)

	p.eventRuntime.Close()
	require.NoError(t, p.eventDispatcher.Flush(t.Context()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	require.Len(t, sink.events, 1)
	conn := sink.events[0].(events.ConnEvent)
	require.EqualValues(t, 2, conn.OriginPackets)
	require.EqualValues(t, 56, conn.OriginIPBytes)
	require.EqualValues(t, 8, conn.OriginBytes)
}
