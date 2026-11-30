package grpcadapter_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func liveFragmentFrames(t *testing.T, vxlan bool) [2][]byte {
	t.Helper()
	ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	ip4 := &layers.IPv4{Version: 4, TTL: 64, Id: 2, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	ip6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolIPv6Fragment, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
	serialize := func(frames ...gopacket.SerializableLayer) []byte {
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, frames...))
		return buffer.Bytes()
	}
	payload := bytes.Repeat([]byte{0x42}, 64)
	port := layers.UDPPort(5080)
	if vxlan {
		inner := serialize(ethernet, ip4, &layers.UDP{SrcPort: 80, DstPort: 81}, gopacket.Payload(payload))
		payload = append([]byte{8, 0, 0, 0, 0, 0, 17, 0}, inner...)
		port, ethernet.EthernetType = 4789, layers.EthernetTypeIPv6
	}
	udp := serialize(&layers.UDP{SrcPort: port, DstPort: port}, gopacket.Payload(payload))
	const firstLength = 64
	var result [2][]byte
	for i, part := range [][]byte{udp[:firstLength], udp[firstLength:]} {
		if vxlan {
			header := [8]byte{byte(layers.IPProtocolUDP), 0, 0, 1, 0, 0, 0, 2}
			if i != 0 {
				binary.BigEndian.PutUint16(header[2:4], firstLength)
			}
			result[i] = serialize(ethernet, ip6, gopacket.Payload(append(header[:], part...)))
		} else {
			ip4.Flags, ip4.FragOffset = layers.IPv4MoreFragments, 0
			if i != 0 {
				ip4.Flags, ip4.FragOffset = 0, firstLength/8
			}
			result[i] = serialize(ethernet, ip4, gopacket.Payload(part))
		}
	}
	return result
}

func liveFragmentFixture(t *testing.T, vxlan bool, final time.Time, known bool) *pipeline.PacketBatch {
	t.Helper()
	frames := liveFragmentFrames(t, vxlan)
	path := filepath.Join(t.TempDir(), "fragment.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, frame := range frames {
		at := time.Unix(100-int64(i), int64(i))
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame) + i}, frame))
	}
	require.NoError(t, file.Close())
	var captured capture.PacketInfo
	require.NoError(t, capture.RunOfflineSourceOrderStream(t.Context(), []string{path}, "", capture.CaptureOptions{ReassembleIPFragments: true, RetainFragmentOriginals: true}, func(_ context.Context, input <-chan capture.PacketInfo) error {
		for info := range input {
			if info.Packet != nil {
				captured = info
			}
		}
		return nil
	}))
	oldGroup := captured.FragmentOriginalRecords()
	require.Equal(t, 2, oldGroup.Len())
	records := make([]packetview.FragmentRecord, oldGroup.Len())
	for i := range records {
		frame, link, ci, ordinal, known := oldGroup.Record(i)
		ci.InterfaceIndex = 7
		records[i] = packetview.FragmentRecord{Data: frame, LinkType: link, Capture: ci, PhysicalOrdinal: ordinal, TimestampKnown: known}
	}
	records[len(records)-1].Capture.Timestamp, records[len(records)-1].TimestampKnown = final, known
	group, err := packetview.NewLiveFragmentOriginalsOnHandle(records, 27, 0)
	require.NoError(t, err)
	envelope := pipeline.NewDecodedPacketEnvelope(captured.Packet, captured.LinkType)
	if known {
		envelope.CaptureTime = final
	} else {
		// A legacy local fallback must not become the captured physical time.
		envelope.CaptureTime = time.Unix(10, 0)
	}
	scope, err := observationscope.New(observationscope.Facts{NodeID: "edge", CaptureEpoch: "native-activation", InterfaceName: "port7", InterfaceIndex: 7, InterfaceIndexKnown: true})
	require.NoError(t, err)
	envelope.FragmentOriginals = group
	envelope.Source = pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, ObservationScope: scope, InterfaceName: scope.InterfaceName(), InterfaceIndex: 7}
	envelope.MatchedFilterIDs, envelope.DirectMatchedFilterIDs = []string{"direct"}, []string{"direct"}
	return &pipeline.PacketBatch{Source: pipeline.SourceProvenance{NodeID: "edge", CaptureEpoch: "transport-epoch", ProducerSessionID: "transport-session"}, Sequence: 3, Packets: []*pipeline.PacketEnvelope{envelope}}
}

func TestLiveFragmentRoundTripKeepsCaptureIdentityAndOptionalTime(t *testing.T) {
	for _, variant := range []struct {
		name       string
		vxlan      bool
		final      time.Time
		known      bool
		compatTime int64
	}{
		{name: "plain with missing time"},
		{name: "plain captured at the Unix epoch", final: time.Unix(0, 0), known: true},
		{name: "VXLAN with exact time", vxlan: true, final: time.Unix(55, 9), known: true, compatTime: 55e9 + 9},
		{name: "VXLAN with wide time", vxlan: true, final: time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC), known: true},
	} {
		t.Run(variant.name, func(t *testing.T) {
			batch := liveFragmentFixture(t, variant.vxlan, variant.final, variant.known)
			wire, err := grpcadapter.ToPacketBatchWithLiveFragmentOriginals(batch)
			require.NoError(t, err)
			p := wire.Packets[0]
			require.Equal(t, variant.compatTime, p.TimestampNs)
			require.Nil(t, p.OfflineProvenance)
			require.Nil(t, p.OfflineFragmentOriginals)
			require.Nil(t, p.PacketViewRecipe)
			require.Equal(t, variant.vxlan, p.LiveFragmentOriginals.ReassembledView != nil)
			stamps := p.LiveFragmentOriginals.Records
			require.Equal(t, variant.known, stamps[len(stamps)-1].Capture.Timestamp != nil)
			_, err = grpcadapter.FromPacketBatch(wire)
			require.ErrorIs(t, err, packetwire.ErrLiveFragmentOriginalsUnsupported)
			decoded, err := grpcadapter.FromPacketBatchWithLiveFragmentOriginals(wire)
			require.NoError(t, err)
			envelope := decoded.Packets[0]
			require.Equal(t, pipeline.SourceGRPC, envelope.Source.Kind)
			require.Equal(t, "transport-epoch", envelope.Source.CaptureEpoch)
			require.Nil(t, envelope.Source.PacketProvenance)
			require.Zero(t, envelope.Source.CapturePolicyGeneration)
			require.True(t, envelope.CaptureTime.Equal(variant.final))
			scope := envelope.Source.ObservationScope
			require.Equal(t, "native-activation", scope.CaptureEpoch())
			require.Empty(t, scope.InputFile())
			require.Equal(t, "edge", scope.NodeID())
			require.Equal(t, "port7", scope.InterfaceName())
			handle, known := scope.LiveHandleIndex()
			require.True(t, known)
			require.Zero(t, handle)
			path, known := scope.Encapsulation()
			require.True(t, known)
			if variant.vxlan {
				require.Equal(t, observationscope.IPv6, scope.IPVersion())
				require.Len(t, path, 1)
				_, _, vni, ok := path[0].VXLAN()
				require.True(t, ok)
				require.EqualValues(t, 17, vni)
			} else {
				require.Equal(t, observationscope.IPv4, scope.IPVersion())
				require.Empty(t, path)
			}
			require.EqualValues(t, 27, envelope.FragmentOriginals.PhysicalPolicyGeneration())
			repacked, err := grpcadapter.ToPacketBatchWithLiveFragmentOriginals(decoded)
			require.NoError(t, err)
			require.True(t, proto.Equal(wire, repacked))
			for i, claim := range stamps {
				want, _, ci, ordinal, timeKnown := batch.Packets[0].FragmentOriginals.Record(i)
				actual, _, recovered, gotOrdinal, gotKnown := envelope.FragmentOriginals.Record(i)
				require.Equal(t, want, actual)
				require.Equal(t, ci.CaptureLength, recovered.CaptureLength)
				require.Equal(t, ci.Length, recovered.Length)
				require.True(t, ci.Timestamp.Equal(recovered.Timestamp))
				require.Equal(t, ordinal, gotOrdinal)
				require.Equal(t, timeKnown, gotKnown)
				claim.Data[0] ^= 0xff
				require.Equal(t, want, actual, "borrowing the protobuf buffer would change accepted physical bytes")
			}
		})
	}
}

func TestLiveFragmentIngressRefusesContradictoryOrUnprovenGroup(t *testing.T) {
	batch := liveFragmentFixture(t, true, time.Unix(55, 9), true)
	wire, err := grpcadapter.ToPacketBatchWithLiveFragmentOriginals(batch)
	require.NoError(t, err)
	for _, change := range []struct {
		name string
		edit func(*data.CapturedPacket)
	}{
		{"altered contributor", func(p *data.CapturedPacket) {
			p.LiveFragmentOriginals.Records[1].Data[len(p.LiveFragmentOriginals.Records[1].Data)-1] ^= 1
		}},
		{"wrong recipe", func(p *data.CapturedPacket) { p.LiveFragmentOriginals.ReassembledView = nil }},
		{"out of order", func(p *data.CapturedPacket) {
			p.LiveFragmentOriginals.Records[1].PhysicalOrdinal = p.LiveFragmentOriginals.Records[0].PhysicalOrdinal
		}},
		{"claimed file provenance", func(p *data.CapturedPacket) { p.OfflineProvenance = &data.OfflinePacketProvenance{} }},
		{"synthetic completion time", func(p *data.CapturedPacket) { p.TimestampNs++ }},
		{"wrong interface", func(p *data.CapturedPacket) { p.InterfaceIndex++ }},
		{"absent policy generation", func(p *data.CapturedPacket) { p.LiveFragmentOriginals.PolicyGeneration = 0 }},
		{"inherited selection", func(p *data.CapturedPacket) { p.InheritedMatchedFilterIds = []string{"inherited"} }},
	} {
		t.Run(change.name, func(t *testing.T) {
			candidate := proto.Clone(wire).(*data.PacketBatch)
			change.edit(candidate.Packets[0])
			decoded, err := grpcadapter.FromPacketBatchWithLiveFragmentOriginals(candidate)
			require.Error(t, err)
			require.Nil(t, decoded)
		})
	}
	batch.Source.NodeID = "other"
	_, err = grpcadapter.ToPacketBatchWithLiveFragmentOriginals(batch)
	require.ErrorContains(t, err, "differs from its live source")
}
