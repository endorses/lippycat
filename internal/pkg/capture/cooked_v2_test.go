package capture

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestCookedV2FieldsDecodeIPAndDescribeOpaqueFrames(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		var network gopacket.SerializableLayer
		header := &layers.LinuxSLL2{EthernetType: layers.EthernetTypeIPv4, InterfaceIndex: 17, AddrType: 1, Addr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
		udp := &layers.UDP{SrcPort: 1000, DstPort: 2000}
		if ipv6 {
			header.EthernetType = layers.EthernetTypeIPv6
			ip := &layers.IPv6{Version: 6, HopLimit: 64, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2"), NextHeader: layers.IPProtocolUDP}
			network = ip
			require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
		} else {
			ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2), Protocol: layers.IPProtocolUDP}
			network = ip
			require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
		}
		buf := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, header, network, udp, gopacket.Payload("payload")))
		raw := append([]byte(nil), buf.Bytes()...)
		fields := ExtractPacketFields(gopacket.NewPacket(raw, layers.LinkTypeLinuxSLL2, gopacket.NoCopy))
		require.Equal(t, "UDP", fields.Protocol)
		require.Equal(t, "1000", fields.SrcPort)
		require.Equal(t, "2000", fields.DstPort)
		require.True(t, fields.HasTransport)
		require.Equal(t, buf.Bytes(), raw)

		// A known-looking EtherType is not authority to decode unknown hardware.
		binary.BigEndian.PutUint16(raw[8:10], 803)
		opaque := ExtractPacketFields(gopacket.NewPacket(raw, layers.LinkTypeLinuxSLL2, gopacket.NoCopy))
		require.Equal(t, "LinuxSLL2", opaque.Protocol)
		require.Equal(t, "02:00:00:00:00:01", opaque.SrcIP)
		require.Contains(t, opaque.Info, "IfIndex: 17")
		require.False(t, opaque.HasTransport)
		require.Empty(t, opaque.SrcPort)
	}
	// Zero and long reported hardware addresses are valid cooked header facts.
	for _, addressLen := range []byte{0, 2, 6, 8, 255} {
		raw := make([]byte, 24)
		binary.BigEndian.PutUint16(raw[:2], 0x88b5)
		binary.BigEndian.PutUint32(raw[4:8], 17)
		binary.BigEndian.PutUint16(raw[8:10], 1)
		raw[11] = addressLen
		fields := ExtractPacketFields(gopacket.NewPacket(raw, layers.LinkTypeLinuxSLL2, gopacket.Default))
		require.Equal(t, "LinuxSLL2", fields.Protocol)
		require.Contains(t, fields.Info, "Type: 0x88b5")
	}
}
