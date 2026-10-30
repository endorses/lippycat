package capture

import (
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestCaptureInterfaceIndexUsesOnlyBackendMetadata(t *testing.T) {
	require.Zero(t, CaptureInterfaceIndex(nil))
	packet := gopacket.NewPacket([]byte{0x45}, layers.LinkTypeRaw, gopacket.Default)
	for _, index := range []int{0, -1, 3, 4096} {
		packet.Metadata().InterfaceIndex = index
		want := uint32(0)
		if index > 0 {
			want = uint32(index)
		}
		require.Equal(t, want, CaptureInterfaceIndex(packet))
	}
	wide := uint64(^uint32(0)) + 1
	if uint64(^uint(0)>>1) >= wide {
		packet.Metadata().InterfaceIndex = int(wide)
		require.Zero(t, CaptureInterfaceIndex(packet), "unrepresentable indices must not alias a different interface")
	}
}

func interfaceIdentityVXLAN(t *testing.T) ([]byte, []byte) {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	udp := &layers.UDP{SrcPort: 12345, DstPort: 5060}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	inner := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	require.NoError(t, gopacket.SerializeLayers(inner, opts,
		&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4},
		ip, udp, gopacket.Payload("SIP/2.0 200 OK\r\n\r\n")))
	outerUDP := &layers.UDP{SrcPort: 45000, DstPort: 4789}
	require.NoError(t, outerUDP.SetNetworkLayerForChecksum(ip))
	outer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(outer, opts, ip, outerUDP,
		&layers.VXLAN{ValidIDFlag: true, VNI: 42}, gopacket.Payload(inner.Bytes())))
	return outer.Bytes(), inner.Bytes()
}

func TestVXLANViewRetainsOuterCaptureInterfaceIndex(t *testing.T) {
	outer, _ := interfaceIdentityVXLAN(t)
	packet := gopacket.NewPacket(outer, layers.LinkTypeRaw, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), CaptureLength: len(outer), Length: len(outer), InterfaceIndex: 37}
	inner, ok := decapsulateVXLAN(packet)
	require.True(t, ok)
	require.Equal(t, 37, inner.Metadata().InterfaceIndex, "the inner view must retain the observed source, not infer a new interface")
	require.Equal(t, packet.Metadata().Timestamp, inner.Metadata().Timestamp)
}

func TestCaptureEffectiveLinkTypeIsIndependentForEachRecord(t *testing.T) {
	outer, inner := interfaceIdentityVXLAN(t)
	plain := inner[14:]
	packets := runFragmentCapture(t, [][]byte{outer, plain}, layers.LinkTypeRaw)
	require.Len(t, packets, 2)
	require.Equal(t, layers.LinkTypeEthernet, packets[0].LinkType)
	require.Equal(t, inner, packets[0].Packet.Data())
	require.Contains(t, []layers.LinkType{layers.LinkTypeRaw, layers.LinkType(12)}, packets[1].LinkType, "the VXLAN record must not relabel the next native raw-IP record")
	require.Equal(t, plain, packets[1].Packet.Data())
	require.NotNil(t, packets[1].Packet.NetworkLayer())
	require.Equal(t, time.Unix(1700000001, 123000), packets[1].Packet.Metadata().Timestamp)
}
