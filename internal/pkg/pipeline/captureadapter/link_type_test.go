package captureadapter

import (
	"context"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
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

func TestWideCaptureLinkTypeSurvivesLocalAndWireAdapters(t *testing.T) {
	for _, code := range []uint32{256, 277, 65535, 65536, math.MaxUint32} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			raw := []byte{0x45, 1, 2, 3}
			originalBytes := append([]byte(nil), raw...)
			packet := gopacket.NewPacket(raw, layers.LinkType(code), gopacket.NoCopy)
			ci := gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 123456789), CaptureLength: len(raw), Length: 64, InterfaceIndex: 17, AncillaryData: []any{"borrowed"}}
			packet.Metadata().CaptureInfo = ci
			info := capture.PacketInfo{Packet: packet, LinkType: layers.LinkType(code), Interface: "input.pcapng", SourcePath: "/capture/input.pcapng", SourceIndex: 2, SourceSequence: 41, SourceInterfaceID: 17}

			envelope := FromPacketInfo(info, pipeline.SourcePCAPReplay)
			require.Equal(t, layers.LinkType(code), envelope.LinkType)
			require.Same(t, packet, envelope.Packet())
			local := ToPacketInfo(envelope)
			require.Equal(t, info, local, "local adapters must preserve the original capture record")

			wire, err := grpcadapter.ToCapturedPacket(envelope)
			require.NoError(t, err)
			require.Equal(t, code, wire.LinkType)
			encoded, err := proto.Marshal(wire)
			require.NoError(t, err)
			decodedWire := &data.CapturedPacket{}
			require.NoError(t, proto.Unmarshal(encoded, decodedWire))
			restored, err := grpcadapter.FromCapturedPacket(decodedWire, pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay})
			require.NoError(t, err)
			out := ToPacketInfo(restored)
			require.Equal(t, code, uint32(out.LinkType))
			require.Equal(t, info.Interface, out.Interface)
			require.Equal(t, info.SourceInterfaceID, out.SourceInterfaceID)
			require.Equal(t, raw, out.Packet.Data())
			require.True(t, ci.Timestamp.Equal(out.Packet.Metadata().Timestamp))
			require.Equal(t, ci.CaptureLength, out.Packet.Metadata().CaptureLength)
			require.Equal(t, ci.Length, out.Packet.Metadata().Length)
			require.Equal(t, ci.InterfaceIndex, out.Packet.Metadata().InterfaceIndex)
			require.Nil(t, out.Packet.LinkLayer(), "an unknown code must not wrap to a known frame decoder")
			require.Nil(t, out.Packet.NetworkLayer())
			require.NotNil(t, out.Packet.ErrorLayer())
			require.Contains(t, out.Packet.ErrorLayer().Error().Error(), fmt.Sprint(code))
			require.Equal(t, originalBytes, raw)
			require.Equal(t, ci, packet.Metadata().CaptureInfo, "borrowed capture metadata must remain unchanged")

			// Wire buffers are detached from the borrowed packet and from the
			// restored envelope, even when the link code cannot be decoded.
			wire.Data[0] = 0xff
			decodedWire.Data[1] = 0xff
			require.Equal(t, originalBytes, packet.Data())
			require.Equal(t, originalBytes, out.Packet.Data())
		})
	}
}

func TestCookedV2InferenceAndRoundTripKeepFrameAndFileInterfaceDistinct(t *testing.T) {
	header := &layers.LinuxSLL2{EthernetType: layers.EthernetTypeIPv4, InterfaceIndex: 0x10203, AddrType: 1, Addr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2), Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 1000, DstPort: 2000}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, header, ip, udp, gopacket.Payload("capture")))
	raw := append([]byte(nil), buf.Bytes()...)
	packet := gopacket.NewPacket(raw, layers.LinkTypeLinuxSLL2, gopacket.NoCopy)
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 123456789), CaptureLength: len(raw), Length: len(raw) + 8, InterfaceIndex: 7, AncillaryData: []any{"file metadata"}}
	packet.Metadata().CaptureInfo = ci
	info := capture.PacketInfo{Packet: packet, Interface: "input.pcapng", SourceInterfaceID: 7}
	envelope := FromPacketInfo(info, pipeline.SourcePCAPReplay)
	require.Equal(t, layers.LinkTypeLinuxSLL2, envelope.LinkType, "missing link type must infer cooked v2 before considering raw IP")
	require.EqualValues(t, 7, envelope.Source.InterfaceIndex, "the file IDB is not the cooked capture-host ifindex")
	wire, err := grpcadapter.ToCapturedPacket(envelope)
	require.NoError(t, err)
	restored, err := grpcadapter.FromCapturedPacket(wire, pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay})
	require.NoError(t, err)
	out := ToPacketInfo(restored)
	require.Equal(t, layers.LinkTypeLinuxSLL2, out.LinkType)
	require.EqualValues(t, 7, out.SourceInterfaceID)
	require.Equal(t, raw, out.Packet.Data())
	require.Equal(t, ci.Timestamp.UnixNano(), out.Packet.Metadata().Timestamp.UnixNano())
	require.Equal(t, ci.CaptureLength, out.Packet.Metadata().CaptureLength)
	require.Equal(t, ci.Length, out.Packet.Metadata().Length)
	require.EqualValues(t, header.InterfaceIndex, out.Packet.Layer(layers.LayerTypeLinuxSLL2).(*layers.LinuxSLL2).InterfaceIndex)
	require.NotNil(t, out.Packet.Layer(layers.LayerTypeUDP))
	require.Equal(t, ci, packet.Metadata().CaptureInfo, "normalization must not modify borrowed packet metadata")
	require.Equal(t, buf.Bytes(), packet.Data())
}

func TestLiveOriginalNULLLinkSurvivesPacketBatch(t *testing.T) {
	raw := []byte{2, 0, 0, 0, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2, 0x04, 0xd2, 0x10, 0xe1, 0, 8, 0, 0}
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 123), CaptureLength: len(raw), Length: len(raw) + 9}
	packet := gopacket.NewPacket(raw, layers.LinkTypeNull, gopacket.NoCopy)
	packet.Metadata().CaptureInfo = ci
	original, err := capture.NewOriginalRecord(raw, layers.LinkTypeNull, ci, packetview.Recipe{Version: packetview.Version})
	require.NoError(t, err)
	capture.StampOriginalRecord(packet, original)
	info := capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeNull, Interface: "mirror"}
	env := FromPacketInfo(info, pipeline.SourceLiveCapture)
	require.Equal(t, layers.LinkTypeNull, env.LinkType)
	wire, err := grpcadapter.ToPacketBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{env}, CreatedAt: ci.Timestamp})
	require.NoError(t, err)
	require.ErrorIs(t, packetwire.ValidateBatchPacketViews(wire, 0), packetwire.ErrPacketViewUnsupported)
	encoded, err := proto.Marshal(wire)
	require.NoError(t, err)
	var received data.PacketBatch
	require.NoError(t, proto.Unmarshal(encoded, &received))
	require.NoError(t, packetwire.ValidateBatchPacketViews(&received, packetwire.OriginalPacketViewProfile))
	require.Len(t, received.Packets, 1)
	p := received.Packets[0]
	require.Nil(t, p.OfflineProvenance)
	require.Equal(t, packetview.Version, p.GetPacketViewRecipe().GetVersion())
	require.Empty(t, p.PacketViewRecipe.Steps)
	require.Zero(t, p.LinkType)
	require.Equal(t, raw, p.Data)
	require.Equal(t, ci.Timestamp.UnixNano(), p.TimestampNs)
	require.EqualValues(t, ci.CaptureLength, p.CaptureLength)
	require.EqualValues(t, ci.Length, p.OriginalLength)
	decoded, err := grpcadapter.FromPacketBatch(&received)
	require.NoError(t, err)
	require.NotNil(t, decoded.Packets[0].Packet().Layer(layers.LayerTypeLoopback))
	require.NotNil(t, decoded.Packets[0].Packet().Layer(layers.LayerTypeUDP))
}

func TestFiniteNULLLinkSurvivesCaptureAndExactWireAdapters(t *testing.T) {
	// DLT_NULL carries a four-byte address family before the IPv4 header.
	raw := []byte{
		2, 0, 0, 0,
		0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2,
		0x04, 0xd2, 0x10, 0xe1, 0, 8, 0, 0,
	}
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 123456789), CaptureLength: len(raw), Length: len(raw) + 9}
	path := filepath.Join(t.TempDir(), "null.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	w := pcapgo.NewWriterNanos(f)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeNull))
	require.NoError(t, w.WritePacket(ci, raw))
	require.NoError(t, f.Close())

	var records []capture.PacketInfo
	err = capture.RunOfflineSourceOrderStream(t.Context(), []string{path}, "", capture.CaptureOptions{SourceNodeID: "hunter"}, func(_ context.Context, input <-chan capture.PacketInfo) error {
		for record := range input {
			records = append(records, record)
		}
		return nil
	})
	require.NoError(t, err)
	require.Len(t, records, 1)
	require.NotNil(t, records[0].Packet.Layer(layers.LayerTypeIPv4))

	envelope := FromPacketInfo(records[0], pipeline.SourcePCAPReplay)
	wire, err := grpcadapter.ToCapturedPacketWithOfflineProvenance(envelope)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeNull, envelope.LinkType)
	require.Equal(t, uint32(layers.LinkTypeNull), wire.LinkType)
	require.Equal(t, raw, wire.Data)
	require.EqualValues(t, ci.CaptureLength, wire.CaptureLength)
	require.EqualValues(t, ci.Length, wire.OriginalLength)
	require.Equal(t, ci.Timestamp.UnixNano(), wire.TimestampNs)

	restored, err := grpcadapter.FromCapturedPacketWithOfflineProvenance(wire, pipeline.SourceProvenance{})
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeNull, restored.LinkType)
	require.NotNil(t, restored.Packet().Layer(layers.LayerTypeLoopback))
	require.NotNil(t, restored.Packet().Layer(layers.LayerTypeIPv4))

	// Packet-only callbacks have no declared file link. Raw IP can still
	// be recognized from the decoder, while opaque bytes stay unclassified.
	ip := gopacket.NewPacket(raw[4:], layers.LayerTypeIPv4, gopacket.NoCopy)
	require.Equal(t, layers.LinkTypeRaw, FromPacketInfo(capture.PacketInfo{Packet: ip}).LinkType)
	unknown := gopacket.NewPacket([]byte{1, 2, 3}, gopacket.LayerTypePayload, gopacket.NoCopy)
	require.Zero(t, FromPacketInfo(capture.PacketInfo{Packet: unknown}).LinkType)
}
