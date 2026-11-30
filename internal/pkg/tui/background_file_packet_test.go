//go:build tui || all

package tui

import (
	"net"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func backgroundHTTPFrame(t *testing.T, link layers.LinkType, path string) []byte {
	t.Helper()
	return backgroundHTTPPayloadFrame(t, link, "GET "+path+" HTTP/1.1\r\nHost: file.test\r\n\r\n")
}

func backgroundHTTPPayloadFrame(t *testing.T, link layers.LinkType, payload string) []byte {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	tcp := &layers.TCP{SrcPort: 12345, DstPort: 80, Seq: 1, ACK: true}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	var prefix gopacket.SerializableLayer
	switch link {
	case layers.LinkTypeEthernet:
		prefix = &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	case layers.LinkTypeNull:
		prefix = &layers.Loopback{Family: layers.ProtocolFamilyIPv4}
	default:
		t.Fatalf("unsupported fixture link %v", link)
	}
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, prefix, ip, tcp, gopacket.Payload(payload)))
	return buffer.Bytes()
}

func TestBackgroundHTTPFallbackAppliesRecipeWithoutReplacingPhysicalBytes(t *testing.T) {
	inner := backgroundHTTPFrame(t, layers.LinkTypeEthernet, "/inner")
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	udp := &layers.UDP{SrcPort: 12345, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: 42}, gopacket.Payload(inner)))
	original := append([]byte(nil), buffer.Bytes()...)
	packet := types.PacketDisplay{Protocol: "HTTP", LinkType: layers.LinkTypeEthernet, RawData: buffer.Bytes(), ViewRecipe: &packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN}}}}
	bp := NewBackgroundProcessor()
	t.Cleanup(bp.Stop)
	bp.Submit(packet, packet.LinkType)
	// Publication snapshots both the bounded recipe and the physical bytes.
	packet.ViewRecipe.Steps[0].Kind = packetview.ESPNULL
	packet.RawData[0] ^= 0xff
	result, ok := receiveBackgroundResult(t, bp).(HTTPPacketResultMsg)
	require.True(t, ok)
	require.Equal(t, "/inner", result.Packet.HTTPData.Path)
	require.Equal(t, "file.test", result.Packet.HTTPData.Host)
	require.Equal(t, original, result.Packet.RawData)
	require.Equal(t, packetview.VXLAN, result.Packet.ViewRecipe.Steps[0].Kind)
}

func TestBackgroundHTTPFallbackUsesEachFilePacketLinkType(t *testing.T) {
	bp := NewBackgroundProcessor()
	t.Cleanup(bp.Stop)
	packets := []components.PacketDisplay{
		{Protocol: "HTTP", LinkType: layers.LinkTypeEthernet, RawData: backgroundHTTPFrame(t, layers.LinkTypeEthernet, "/ethernet"), FileFacts: &types.FilePacketFacts{SourcePath: "first.pcap"}},
		{Protocol: "HTTP", LinkType: layers.LinkTypeNull, RawData: backgroundHTTPFrame(t, layers.LinkTypeNull, "/null"), FileFacts: &types.FilePacketFacts{SourcePath: "second.pcapng"}},
	}
	bp.SubmitBatch(packets, layers.LinkTypeEthernet)
	first := receiveBackgroundResult(t, bp).(HTTPPacketResultMsg)
	second := receiveBackgroundResult(t, bp).(HTTPPacketResultMsg)
	require.Equal(t, "/ethernet", first.Packet.HTTPData.Path)
	require.Equal(t, "/null", second.Packet.HTTPData.Path)
	require.Equal(t, layers.LinkTypeNull, second.Packet.LinkType)
}

func TestBackgroundHTTPFallbackRefusesInvalidRecipe(t *testing.T) {
	bp := NewBackgroundProcessor()
	t.Cleanup(bp.Stop)
	packet := types.PacketDisplay{Protocol: "HTTP", LinkType: layers.LinkTypeEthernet, RawData: backgroundHTTPFrame(t, layers.LinkTypeEthernet, "/outer"), ViewRecipe: &packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN}}}}
	bp.processPacket(backgroundPacket{packet: packet, linkType: packet.LinkType})
	require.Empty(t, bp.resultChan, "a recipe refusal must not fall back to parsing the outer HTTP frame")
}

func TestBackgroundHTTPFallbackDoesNotInventSplitRequestReassembly(t *testing.T) {
	bp := NewBackgroundProcessor()
	t.Cleanup(bp.Stop)
	for _, payload := range []string{"GET /spl", "it HTTP/1.1\r\nHost: file.test\r\n\r\n"} {
		packet := types.PacketDisplay{Protocol: "HTTP", LinkType: layers.LinkTypeEthernet, RawData: backgroundHTTPPayloadFrame(t, layers.LinkTypeEthernet, payload)}
		bp.processPacket(backgroundPacket{packet: packet, linkType: packet.LinkType})
	}
	require.Empty(t, bp.resultChan, "packet-local fallback must not join independently delivered segments")
}
