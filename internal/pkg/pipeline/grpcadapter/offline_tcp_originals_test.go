package grpcadapter

import (
	"bytes"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

const finiteTCPMessage = "MESSAGE sip:local@example.test SIP/2.0\nCall-ID: finite-tcp\nCSeq: 13 MESSAGE\nl: 4\n\n\r\n\r\n"

func finiteTCPFrame(t *testing.T, seq uint32, port layers.TCPPort, payload string) []byte {
	t.Helper()
	link := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{0, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	tcp := &layers.TCP{SrcPort: port, DstPort: 5060, Seq: seq, ACK: true}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, link, ip, tcp, gopacket.Payload(payload)))
	return buf.Bytes()
}

func finiteTCPBatch(t *testing.T) (*pipeline.PacketBatch, []byte, []byte) {
	t.Helper()
	return finiteTCPBatchSplit(t, 30, finiteTCPMessage, finiteTCPMessage)
}

func finiteTCPBatchSplit(t *testing.T, split int, physical, representative string) (*pipeline.PacketBatch, []byte, []byte) {
	t.Helper()
	begin := uint32(math.MaxUint32 - 10)
	// The completing sequence arrives first in file order and wraps TCP seq.
	first := finiteTCPFrame(t, begin, 5060, physical[:split])
	second := finiteTCPFrame(t, begin+uint32(split), 5060, physical[split:])
	logical := finiteTCPFrame(t, 1, 5060, representative)
	at := time.Unix(100, 8)
	firstInfo := gopacket.CaptureInfo{Timestamp: at.Add(time.Nanosecond), CaptureLength: len(first), Length: len(first)}
	lastInfo := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(second), Length: len(second)}
	logicalInfo := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(logical), Length: len(logical)}
	context := offline.CaptureContext{Format: offline.CaptureFormatPCAP, ByteOrder: offline.CaptureLittleEndian, LinkType: uint32(layers.LinkTypeEthernet), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9}
	provenance := &offline.PacketProvenance{Context: context, Derived: true, SourcePath: "call.pcap", PhysicalOrdinal: 5, LogicalSequence: 6, OriginalCapture: lastInfo, OriginalLinkType: layers.LinkTypeEthernet, EffectiveCapture: logicalInfo, EffectiveLinkType: layers.LinkTypeEthernet}
	metadata, err := MetadataFromProto(&data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "finite-tcp", Method: "MESSAGE", CseqMethod: "MESSAGE", CseqNumber: 13}})
	require.NoError(t, err)
	e := &pipeline.PacketEnvelope{Data: logical, CaptureLength: len(logical), OriginalLength: len(logical), LinkType: layers.LinkTypeEthernet, CaptureTime: at, Metadata: metadata,
		Source: pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, CaptureEpoch: "native-file", PacketProvenance: provenance, ObservationTime: firstInfo.Timestamp, ObservationTimeKnown: true}}
	for _, record := range []struct {
		packet []byte
		ci     gopacket.CaptureInfo
	}{{second, lastInfo}, {first, firstInfo}} {
		original, err := packetview.NewOriginalRecord(record.packet, layers.LinkTypeEthernet, record.ci, packetview.Recipe{Version: packetview.Version})
		require.NoError(t, err)
		e.TCPOriginals = append(e.TCPOriginals, original)
	}
	e.TCPOriginalOrdinals = []uint64{5, 6}
	return &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{e}, Source: pipeline.SourceProvenance{NodeID: "hunter", ProducerSessionID: "session", CaptureEpoch: "transport"}}, second, first
}

func TestOfflineTCPOriginalsRoundTripKeepsPhysicalFileOrderAndOwnedBytes(t *testing.T) {
	batch, second, first := finiteTCPBatch(t)
	batch.SignedCapturePolicy = []byte("opaque shared capture snapshot")
	wire, err := ToPacketBatchWithOfflineTCPOriginals(batch)
	require.NoError(t, err)
	wire.Packets[0].Metadata.Sip.VisitedNetworkId = "preserved annotation"
	rawBefore, err := proto.MarshalOptions{Deterministic: true}.Marshal(wire)
	require.NoError(t, err)
	group := wire.Packets[0].OfflineTcpOriginals
	require.Equal(t, second, group.Records[0].Data)
	require.Equal(t, first, group.Records[1].Data)
	verifiedContent := proto.CloneOf(wire)
	borrowedData := &group.Records[0].Data[0]
	require.NoError(t, VerifyPacketBatchWithOfflineTCPOriginals(wire))
	require.True(t, proto.Equal(verifiedContent, wire))
	require.Same(t, borrowedData, &wire.Packets[0].OfflineTcpOriginals.Records[0].Data[0])
	decoded, err := FromPacketBatchWithOfflineTCPOriginals(wire)
	require.NoError(t, err)
	e := decoded.Packets[0]
	require.Equal(t, []uint64{5, 6}, e.TCPOriginalOrdinals)
	require.Equal(t, batch.Packets[0].Data, e.Data)
	require.Equal(t, "native-file", e.Source.ObservationScope.CaptureEpoch())
	require.Equal(t, "transport", e.Source.CaptureEpoch)
	require.Equal(t, second, e.TCPOriginals[0].Data())
	require.Equal(t, first, e.TCPOriginals[1].Data())
	projected, err := ToPacketBatchWithOfflineProvenance(decoded)
	require.NoError(t, err)
	require.Nil(t, projected.Packets[0].OfflineTcpOriginals)
	require.Equal(t, e.Data, projected.Packets[0].Data)
	annotation := projected.Packets[0].Metadata
	requireOfflineTCPSIPTuple(t, annotation)
	require.Equal(t, "preserved annotation", annotation.Sip.VisitedNetworkId)
	require.Equal(t, "192.0.2.1", e.Metadata.SourceIP)
	rawAfter, err := proto.MarshalOptions{Deterministic: true}.Marshal(wire)
	require.NoError(t, err)
	require.Equal(t, rawBefore, rawAfter, "logical tuple projection leaves deterministic custody bytes untouched")
	group.Records[0].Data[0]++
	require.Equal(t, second, e.TCPOriginals[0].Data())
	require.Equal(t, second, batch.Packets[0].TCPOriginals[0].Data())
}

func TestOfflineTCPOriginalsDecodeCreditKeepsTheEntireBacking(t *testing.T) {
	batch, first, last := finiteTCPBatch(t)
	wire, err := ToPacketBatchWithOfflineTCPOriginals(batch)
	require.NoError(t, err)
	prepaid := uint64(3 * proto.Size(wire))
	pool := payloadbudget.New(prepaid)
	credit, err := pool.TryCredit(prepaid)
	require.NoError(t, err)
	defer credit.Close()
	decoded, err := FromPacketBatchWithOfflineTCPOriginals(wire)
	require.NoError(t, err)
	packet := decoded.Packets[0]
	whole := uint64(len(first) + len(last) + len(packet.Data) + len(packet.Metadata.Payload))
	require.NoError(t, packet.ReserveForwardingPayloadCredit(credit))
	held := pool.ReservationSnapshot()
	require.Equal(t, whole, held.BackingBytes)
	require.Equal(t, prepaid-whole, held.DiskCreditBytes)
	require.Equal(t, prepaid, held.ReservedBytes)
	credit.Close()
	require.Equal(t, whole, pool.Snapshot().Bytes)
	decoded.ReleaseForwardingPayload()
	decoded.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}

func requireOfflineTCPSIPTuple(t *testing.T, annotation *data.PacketMetadata) {
	t.Helper()
	require.Equal(t, "TCP", annotation.GetTransport())
	require.Equal(t, "SIP", annotation.GetProtocol())
	require.Equal(t, "192.0.2.1", annotation.GetSrcIp())
	require.Equal(t, "192.0.2.2", annotation.GetDstIp())
	require.EqualValues(t, 5060, annotation.GetSrcPort())
	require.EqualValues(t, 5060, annotation.GetDstPort())
}

func TestOfflineTCPOriginalsStartLineAcrossSegments(t *testing.T) {
	lf := strings.IndexByte(finiteTCPMessage, '\n')
	crlfMessage := finiteTCPMessage[:lf] + "\r" + finiteTCPMessage[lf:]
	for _, tc := range []struct {
		name, physical, logical string
		split                   int
	}{
		{"split before physical LF", finiteTCPMessage, crlfMessage, lf},
		{"split physical CRLF", crlfMessage, crlfMessage, lf + 1},
		{"start-line whitespace", " " + finiteTCPMessage, " " + crlfMessage, lf + 1},
		{"trimmed start-line carriage return", crlfMessage[:lf] + "\r" + crlfMessage[lf:], crlfMessage, lf + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			batch, second, first := finiteTCPBatchSplit(t, tc.split, tc.physical, tc.logical)
			wire, err := ToPacketBatchWithOfflineTCPOriginals(batch)
			require.NoError(t, err)
			decoded, err := FromPacketBatchWithOfflineTCPOriginals(wire)
			require.NoError(t, err)
			require.Equal(t, second, decoded.Packets[0].TCPOriginals[0].Data())
			require.Equal(t, first, decoded.Packets[0].TCPOriginals[1].Data())
		})
	}
}

func TestOfflineTCPOriginalsRejectInvalidMembersAndSIPAttribution(t *testing.T) {
	batch, _, _ := finiteTCPBatch(t)
	wire, err := ToPacketBatchWithOfflineTCPOriginals(batch)
	require.NoError(t, err)
	for _, tc := range []struct {
		name   string
		mutate func(*data.CapturedPacket)
	}{
		{"wrong direction", func(p *data.CapturedPacket) {
			p.OfflineTcpOriginals.Records[1].Data = finiteTCPFrame(t, math.MaxUint32-10, 5061, finiteTCPMessage[:30])
		}},
		{"gap", func(p *data.CapturedPacket) {
			p.OfflineTcpOriginals.Records[1].Data = finiteTCPFrame(t, math.MaxUint32-11, 5060, finiteTCPMessage[:30])
		}},
		{"overlap", func(p *data.CapturedPacket) {
			p.OfflineTcpOriginals.Records[1].Data = finiteTCPFrame(t, math.MaxUint32-9, 5060, finiteTCPMessage[:30])
		}},
		{"wrong bytes", func(p *data.CapturedPacket) {
			p.OfflineTcpOriginals.Records[1].Data = finiteTCPFrame(t, math.MaxUint32-10, 5060, "B"+finiteTCPMessage[1:30])
		}},
		{"connection end before completion", func(p *data.CapturedPacket) {
			const tcpFlagsOffset = 14 + 20 + 13
			p.OfflineTcpOriginals.Records[1].Data[tcpFlagsOffset] |= 1 // FIN
		}},
		{"timestamp anchor", func(p *data.CapturedPacket) {
			p.OfflineTcpOriginals.Records[0].Capture.Timestamp.Nanoseconds--
		}},
		{"ordinal anchor", func(p *data.CapturedPacket) {
			p.OfflineTcpOriginals.Records[0].PhysicalOrdinal--
		}},
		{"wrong call attribution", func(p *data.CapturedPacket) { p.Metadata.Sip.CallId = "different" }},
		{"wrong dialog attribution", func(p *data.CapturedPacket) { p.Metadata.Sip.FromTag = "different" }},
		{"wrong source address", func(p *data.CapturedPacket) { p.Metadata.SrcIp = "192.0.2.2" }},
		{"wrong destination port", func(p *data.CapturedPacket) { p.Metadata.DstPort = 1234 }},
		{"inherited selection", func(p *data.CapturedPacket) { p.InheritedMatchedFilterIds = []string{"inherited"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := proto.Clone(wire).(*data.PacketBatch)
			tc.mutate(in.Packets[0])
			require.Error(t, VerifyPacketBatchWithOfflineTCPOriginals(in))
			_, err := FromPacketBatchWithOfflineTCPOriginals(in)
			require.Error(t, err)
		})
	}
}

func TestOfflineTCPOriginalsAllowOnlySelectedMessageForDerivedFallback(t *testing.T) {
	batch, _, _ := finiteTCPBatch(t)
	e := batch.Packets[0]
	e.TCPOriginals, e.TCPOriginalOrdinals = nil, nil
	wire, err := ToPacketBatchWithOfflineTCPOriginals(batch)
	require.NoError(t, err)
	require.False(t, packetwire.HasOfflineTCPOriginals(wire))
	decoder, err := FromPacketBatchWithOfflineTCPOriginals(wire)
	require.NoError(t, err)
	require.Empty(t, decoder.Packets[0].TCPOriginals)
	projected, err := ToPacketBatchWithOfflineProvenance(decoder)
	require.NoError(t, err)
	requireOfflineTCPSIPTuple(t, projected.Packets[0].Metadata)
	combined := finiteTCPFrame(t, 1, 5060, finiteTCPMessage+finiteTCPMessage)
	e.Data = combined
	e.CaptureLength, e.OriginalLength = len(combined), len(combined)
	e.Source.PacketProvenance.EffectiveCapture.CaptureLength = len(combined)
	e.Source.PacketProvenance.EffectiveCapture.Length = len(combined)
	rejected, err := ToPacketBatchWithOfflineTCPOriginals(batch)
	require.ErrorContains(t, err, "one complete selected message")
	require.Nil(t, rejected)
}

func TestOfflineTCPOriginalsProfilePreservesDerivedUDP(t *testing.T) {
	batch, _, _ := finiteTCPBatch(t)
	e := batch.Packets[0]
	e.TCPOriginals, e.TCPOriginalOrdinals = nil, nil
	// UDP source products may also be derived SIP after native IP reassembly.
	// Their existing provenance semantics are independent of TCP retention.
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{0, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	udp := &layers.UDP{SrcPort: 5060, DstPort: 5060}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, eth, ip, udp, gopacket.Payload(finiteTCPMessage)))
	e.Data = buf.Bytes()
	e.CaptureLength, e.OriginalLength = len(e.Data), len(e.Data)
	e.Source.PacketProvenance.EffectiveCapture.CaptureLength = len(e.Data)
	e.Source.PacketProvenance.EffectiveCapture.Length = len(e.Data)
	wire, err := ToPacketBatchWithOfflineTCPOriginals(batch)
	require.NoError(t, err)
	decoded, err := FromPacketBatchWithOfflineTCPOriginals(wire)
	require.NoError(t, err)
	require.Empty(t, decoded.Packets[0].TCPOriginals)
	require.NotNil(t, decoded.Packets[0].Packet().Layer(layers.LayerTypeUDP))
	projected, err := ToPacketBatchWithOfflineProvenance(decoded)
	require.NoError(t, err)
	require.True(t, proto.Equal(wire.Packets[0].Metadata, projected.Packets[0].Metadata))
}

func TestOfflineTCPOriginalsRefusedBeforeOtherWireProfiles(t *testing.T) {
	batch, _, _ := finiteTCPBatch(t)
	wire, err := ToPacketBatchWithOfflineTCPOriginals(batch)
	require.NoError(t, err)
	_, err = FromPacketBatch(wire)
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
	_, err = FromPacketBatchWithOfflineProvenance(wire)
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
	_, err = FromPacketBatchWithOfflineFragmentOriginals(wire)
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
	encoded, err := proto.Marshal(wire)
	require.NoError(t, err)
	require.Error(t, packetwire.RejectOfflineProvenanceBatchWire(encoded))
	require.Error(t, packetwire.RejectOfflineProvenanceBatchReader(bytes.NewReader(encoded), int64(len(encoded))))
	require.ErrorIs(t, packetwire.ValidateDurablePacketBatchWire(encoded, 1, 1, 0), packetwire.ErrOfflineTCPOriginalsUnsupported)
}
