package grpcadapter

import (
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func packetViewVXLAN(t *testing.T) ([]byte, []byte) {
	t.Helper()
	serialize := func(src, dst string, sport, dport layers.UDPPort, extra ...gopacket.SerializableLayer) []byte {
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst)}
		udp := &layers.UDP{SrcPort: sport, DstPort: dport}
		require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
		out := gopacket.NewSerializeBuffer()
		all := []gopacket.SerializableLayer{eth, ip, udp}
		all = append(all, extra...)
		require.NoError(t, gopacket.SerializeLayers(out, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, all...))
		return out.Bytes()
	}
	inner := serialize("192.0.2.1", "192.0.2.2", 41000, 42000, gopacket.Payload([]byte("inner evidence")))
	outer := serialize("198.51.100.1", "198.51.100.2", 40000, 4789, &layers.VXLAN{ValidIDFlag: true, VNI: 37}, gopacket.Payload(inner))
	return outer, inner
}

func TestOriginalRecipeRoundTripReplaysAnalysisAndPreservesPhysicalBytes(t *testing.T) {
	outer, inner := packetViewVXLAN(t)
	original := append([]byte(nil), outer...)
	recipe := &data.PacketViewRecipe{Version: 1, Steps: []*data.PacketViewStep{{Kind: data.PacketViewStep_VXLAN_EXTRACT}}}
	in := &data.CapturedPacket{Data: outer, LinkType: uint32(layers.LinkTypeEthernet), TimestampNs: time.Unix(123, 456).UnixNano(), CaptureLength: uint32(len(outer)), OriginalLength: uint32(len(outer) + 7), PacketViewRecipe: recipe}
	envelope, err := FromCapturedPacket(in, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC})
	require.NoError(t, err)
	require.NotNil(t, envelope.Original)
	require.Equal(t, inner, envelope.Data)
	require.Equal(t, "192.0.2.1", envelope.Packet().NetworkLayer().NetworkFlow().Src().String())
	outer[0] ^= 0xff
	recipe.Steps[0].InnerLength = 999
	require.Equal(t, original, envelope.Original.Data())
	out, err := ToCapturedPacket(envelope)
	require.NoError(t, err)
	require.Equal(t, original, out.Data)
	require.Equal(t, in.TimestampNs, out.TimestampNs)
	require.Equal(t, uint32(len(original)+7), out.OriginalLength)
	require.True(t, proto.Equal(&data.PacketViewRecipe{Version: 1, Steps: []*data.PacketViewStep{{Kind: data.PacketViewStep_VXLAN_EXTRACT}}}, out.PacketViewRecipe))
	require.ErrorIs(t, packetwire.ValidateBatchPacketViews(&data.PacketBatch{Packets: []*data.CapturedPacket{out}}, 0), packetwire.ErrPacketViewUnsupported)
	require.NoError(t, packetwire.ValidateBatchPacketViews(&data.PacketBatch{Packets: []*data.CapturedPacket{out}}, 1))
}

func TestOpaqueRecipeCannotBorrowSenderSemanticMetadata(t *testing.T) {
	outer, _ := packetViewVXLAN(t)
	in := &data.CapturedPacket{Data: outer, LinkType: 1, CaptureLength: uint32(len(outer)), OriginalLength: uint32(len(outer)), PacketViewRecipe: &data.PacketViewRecipe{Version: 1}, Metadata: &data.PacketMetadata{Protocol: "SIP", Sip: &data.SIPMetadata{CallId: "forged"}}}
	env, err := FromCapturedPacket(in, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC})
	require.NoError(t, err)
	require.Equal(t, packetview.Opaque, packetview.StatusOf(env.Packet()))
	require.Equal(t, "198.51.100.1", env.Packet().NetworkLayer().NetworkFlow().Src().String())
	require.Nil(t, env.Packet().TransportLayer())
	require.Nil(t, env.Packet().ApplicationLayer())
	require.Nil(t, env.Packet().Layer(layers.LayerTypeTCP))
	require.Nil(t, env.Metadata)
	out, err := ToCapturedPacket(env)
	require.NoError(t, err)
	require.Equal(t, outer, out.Data)
	require.NotNil(t, out.PacketViewRecipe)
	require.Nil(t, out.Metadata)
	_, err = packetwire.AnalysisCapturedPacket(in)
	require.Error(t, err)
}

func TestInvalidRecipeNeverFallsBackToLegacyBytes(t *testing.T) {
	outer, _ := packetViewVXLAN(t)
	for _, recipe := range []*data.PacketViewRecipe{{Version: 2}, {Version: 1, Steps: []*data.PacketViewStep{nil}}, {Version: 1, Steps: []*data.PacketViewStep{{Kind: data.PacketViewStep_ESP_NULL_REWRITE, Protocol: 6, InnerLength: 20}}}, {Version: 1, Steps: []*data.PacketViewStep{{Kind: data.PacketViewStep_VXLAN_EXTRACT, Protocol: 6}}}} {
		in := &data.CapturedPacket{Data: outer, LinkType: 1, CaptureLength: uint32(len(outer)), OriginalLength: uint32(len(outer)), PacketViewRecipe: recipe}
		_, err := FromCapturedPacket(in, pipeline.SourceProvenance{})
		require.Error(t, err)
		require.Error(t, packetwire.ValidateBatchPacketViews(&data.PacketBatch{Packets: []*data.CapturedPacket{in}}, 1))
	}
}
