package grpcadapter_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func fragmentedTCPReplayMessage() []byte {
	body := strings.Repeat("test data\r\n", 20)
	return []byte(fmt.Sprintf("MESSAGE sip:local@example.test SIP/2.0\r\nCall-ID: finite-tcp\r\nCSeq: 13 MESSAGE\r\nl: %d\r\n\r\n%s", len(body), body))
}

func finiteFragmentedTCPBatch(t *testing.T, ipv6 bool) *pipeline.PacketBatch {
	t.Helper()
	message := fragmentedTCPReplayMessage()
	const sequence = 100
	firstCut, lastCut := len(message)/3, 2*len(message)/3
	first := eventfixture.TCPFragmentFrames(t, ipv6, 42, sequence, message[:firstCut])
	middle := eventfixture.TCPFragmentFixtureWholeFrame(t, ipv6, 43, sequence+uint32(firstCut), message[firstCut:lastCut])
	last := eventfixture.TCPFragmentFrames(t, ipv6, 44, sequence+uint32(lastCut), message[lastCut:])
	logical := eventfixture.TCPFragmentFixtureWholeFrame(t, ipv6, 45, sequence, message)

	// The final TCP segment completes in file position 2. A previous
	// segment completes later at position 4 and its time is earlier.
	frames := [][]byte{first[1], last[1], last[0], middle, first[0]}
	ordinals := []packetview.TCPFragmentCompletion{{Ordinal: 4, Known: true}, {Ordinal: 2, Known: true}, {Ordinal: 2, Known: true}, {}, {Ordinal: 4, Known: true}}
	return finiteTCPBatchFromFrames(t, frames, ordinals, logical, 2)
}

func finiteTCPBatchFromFrames(t *testing.T, frames [][]byte, ordinals []packetview.TCPFragmentCompletion, logical []byte, completion int) *pipeline.PacketBatch {
	t.Helper()
	context := offline.CaptureContext{Format: offline.CaptureFormatPCAP, ByteOrder: offline.CaptureLittleEndian, LinkType: uint32(layers.LinkTypeEthernet), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9}
	metadata, err := grpcadapter.MetadataFromProto(&data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "finite-tcp", Method: "MESSAGE", CseqMethod: "MESSAGE", CseqNumber: 13}})
	require.NoError(t, err)
	e := &pipeline.PacketEnvelope{Data: logical, CaptureLength: len(logical), OriginalLength: len(logical), LinkType: layers.LinkTypeEthernet, Metadata: metadata,
		TCPOriginalFragmentCompletions: ordinals}
	var observationTime time.Time
	for i, frame := range frames {
		at := time.Unix(100, int64(100+len(frames)-i)).UTC()
		if i == 0 {
			observationTime = at
		}
		info := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame)}
		original, err := packetview.NewOriginalRecord(frame, layers.LinkTypeEthernet, info, packetview.Recipe{Version: packetview.Version})
		require.NoError(t, err)
		e.TCPOriginals = append(e.TCPOriginals, original)
		e.TCPOriginalOrdinals = append(e.TCPOriginalOrdinals, uint64(i))
	}
	anchor := e.TCPOriginals[completion].CaptureInfo()
	logicalInfo := gopacket.CaptureInfo{Timestamp: anchor.Timestamp, CaptureLength: len(logical), Length: len(logical)}
	provenance := &offline.PacketProvenance{Context: context, Derived: true, SourcePath: "call.pcap", PhysicalOrdinal: uint64(completion), LogicalSequence: 6, OriginalCapture: anchor, OriginalLinkType: layers.LinkTypeEthernet, EffectiveCapture: logicalInfo, EffectiveLinkType: layers.LinkTypeEthernet}
	e.CaptureTime = anchor.Timestamp
	e.Source = pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, CaptureEpoch: "native-file", PacketProvenance: provenance, ObservationTime: observationTime, ObservationTimeKnown: true}
	return &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{e}, Source: pipeline.SourceProvenance{NodeID: "hunter", ProducerSessionID: "session", CaptureEpoch: "transport"}}
}

func TestDirectFiniteTCPOriginalsRoundTripMixedFragments(t *testing.T) {
	for _, family := range []struct {
		name string
		ipv6 bool
	}{{name: "IPv4"}, {name: "IPv6", ipv6: true}} {
		t.Run(family.name, func(t *testing.T) {
			batch := finiteFragmentedTCPBatch(t, family.ipv6)
			const version = packetwire.OfflineTCPFragmentOriginalsVersion
			wire, err := grpcadapter.ToPacketBatchWithOfflineTCPOriginalsForVersion(batch, version)
			require.NoError(t, err)
			group := wire.Packets[0].OfflineTcpOriginals
			require.Equal(t, version, group.Version)
			require.Equal(t, proto.Uint64(4), group.Records[0].FragmentCompletionOrdinal)
			require.Equal(t, proto.Uint64(2), group.Records[1].FragmentCompletionOrdinal)
			require.Nil(t, group.Records[3].FragmentCompletionOrdinal)
			before := proto.CloneOf(wire)
			decoded, err := grpcadapter.FromPacketBatchWithOfflineTCPOriginalsForVersion(wire, version)
			require.NoError(t, err)
			require.True(t, proto.Equal(before, wire))
			packet := decoded.Packets[0]
			original := batch.Packets[0]
			require.Equal(t, original.Data, packet.Data)
			require.Equal(t, original.Source.PacketProvenance.OriginalCapture, packet.Source.PacketProvenance.OriginalCapture)
			require.Equal(t, original.TCPOriginalOrdinals, packet.TCPOriginalOrdinals)
			require.Equal(t, original.TCPOriginalFragmentCompletions, packet.TCPOriginalFragmentCompletions)
			require.Len(t, packet.TCPOriginals, len(original.TCPOriginals))
			for i, want := range original.TCPOriginals {
				require.Equal(t, want.CaptureInfo(), packet.TCPOriginals[i].CaptureInfo())
				require.Equal(t, want.Data(), packet.TCPOriginals[i].Data())
			}
			group.Records[0].Data[0] ^= 0xff
			require.Equal(t, original.TCPOriginals[0].Data(), packet.TCPOriginals[0].Data())
		})
	}
}

func TestDirectFiniteTCPOriginalsRejectForgedGroupsAndLegacyProfiles(t *testing.T) {
	const version = packetwire.OfflineTCPFragmentOriginalsVersion
	wire, err := grpcadapter.ToPacketBatchWithOfflineTCPOriginalsForVersion(finiteFragmentedTCPBatch(t, false), version)
	require.NoError(t, err)
	require.Error(t, grpcadapter.VerifyPacketBatchWithOfflineTCPOriginals(wire))
	_, err = grpcadapter.FromPacketBatchWithOfflineTCPOriginals(wire)
	require.Error(t, err)
	_, err = grpcadapter.ToPacketBatchWithOfflineTCPOriginals(finiteFragmentedTCPBatch(t, false))
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
	for _, tc := range []struct {
		name   string
		mutate func(*data.OfflineTCPOriginals)
	}{
		{"v1 with member fields", func(g *data.OfflineTCPOriginals) { g.Version = 1 }},
		{"unmarked fragment", func(g *data.OfflineTCPOriginals) { g.Records[0].FragmentCompletionOrdinal = nil }},
		{"unobserved completion", func(g *data.OfflineTCPOriginals) { g.Records[1].FragmentCompletionOrdinal = proto.Uint64(5) }},
		{"cross-datagram membership", func(g *data.OfflineTCPOriginals) { g.Records[0].FragmentCompletionOrdinal = proto.Uint64(2) }},
		{"member after completion", func(g *data.OfflineTCPOriginals) { g.Records[4].FragmentCompletionOrdinal = proto.Uint64(2) }},
		{"marked native record", func(g *data.OfflineTCPOriginals) { g.Records[3].FragmentCompletionOrdinal = proto.Uint64(3) }},
		{"forged completion timestamp", func(g *data.OfflineTCPOriginals) { g.Records[2].Capture.Timestamp.Nanoseconds-- }},
		{"bytes after end of fragment", func(g *data.OfflineTCPOriginals) {
			record := g.Records[0]
			record.Data = append(record.Data, bytes.Repeat([]byte{0x61}, 64)...)
			record.Capture.CaptureLength = uint32(len(record.Data))
			record.Capture.OriginalLength = uint32(len(record.Data))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := proto.CloneOf(wire)
			tc.mutate(changed.Packets[0].OfflineTcpOriginals)
			require.Error(t, grpcadapter.VerifyPacketBatchWithOfflineTCPOriginalsForVersion(changed, version))
			_, err := grpcadapter.FromPacketBatchWithOfflineTCPOriginalsForVersion(changed, version)
			require.Error(t, err)
		})
	}
	for _, version := range []uint32{packetwire.OfflineTCPOriginalsVersion, version} {
		changed := proto.CloneOf(wire)
		changed.Packets[0].OfflineTcpOriginals.Version = version
		raw, err := proto.Marshal(changed)
		require.NoError(t, err)
		require.ErrorIs(t, packetwire.ValidateDurablePacketBatchWireWithTCPOriginals(raw, 1, 0, 0, 1), packetwire.ErrOfflineTCPOriginalsUnsupported)
		require.Error(t, packetwire.ValidateDurablePacketBatchHeadersWithTCPOriginals(changed, 1, 0, 0, 1))
	}
	native := eventfixture.TCPFragmentFixtureWholeFrame(t, false, 1, 100, fragmentedTCPReplayMessage())
	legacy := finiteTCPBatchFromFrames(t, [][]byte{native}, nil, native, 0)
	v1, err := grpcadapter.ToPacketBatchWithOfflineTCPOriginals(legacy)
	require.NoError(t, err)
	legacyBytes, err := proto.Marshal(v1)
	require.NoError(t, err)
	require.NoError(t, packetwire.ValidateDurablePacketBatchWireWithTCPOriginals(legacyBytes, 1, 0, 0, 1))
	require.Error(t, grpcadapter.VerifyPacketBatchWithOfflineTCPOriginalsForVersion(v1, version))
}

func TestDirectFiniteTCPOriginalsKnownZeroCompletesAtomicIPv6(t *testing.T) {
	message := fragmentedTCPReplayMessage()
	logical := eventfixture.TCPFragmentFixtureWholeFrame(t, true, 0, 100, message)
	atomic := atomicIPv6TCPFrame(logical)
	batch := finiteTCPBatchFromFrames(t, [][]byte{atomic}, []packetview.TCPFragmentCompletion{{Known: true}}, logical, 0)
	const version = packetwire.OfflineTCPFragmentOriginalsVersion
	wire, err := grpcadapter.ToPacketBatchWithOfflineTCPOriginalsForVersion(batch, version)
	require.NoError(t, err)
	require.Equal(t, proto.Uint64(0), wire.Packets[0].OfflineTcpOriginals.Records[0].FragmentCompletionOrdinal)
	decoded, err := grpcadapter.FromPacketBatchWithOfflineTCPOriginalsForVersion(wire, version)
	require.NoError(t, err)
	require.Equal(t, atomic, decoded.Packets[0].TCPOriginals[0].Data())
	require.Equal(t, []packetview.TCPFragmentCompletion{{Known: true}}, decoded.Packets[0].TCPOriginalFragmentCompletions)
}

func atomicIPv6TCPFrame(logical []byte) []byte {
	const ipv6Header, ipOffset = 40, 14
	const transportOffset = ipv6Header + ipOffset
	fragment := []byte{byte(layers.IPProtocolTCP), 0, 0, 0, 0, 0, 0, 1}
	atomic := append(bytes.Clone(logical[:transportOffset]), fragment...)
	atomic = append(atomic, logical[transportOffset:]...)
	atomic[ipOffset+6] = byte(layers.IPProtocolIPv6Fragment)
	binary.BigEndian.PutUint16(atomic[ipOffset+4:], uint16(len(atomic)-transportOffset))
	return atomic
}
