package dns

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestSelectionNamesValidateEntireWireBeforeVisitingAllAdvertisedNames(t *testing.T) {
	message := &layers.DNS{ID: 7, QR: true, Questions: []layers.DNSQuestion{{Name: []byte("first.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}, {Name: []byte("SeLeCtEd.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}, Answers: []layers.DNSResourceRecord{{Name: []byte("owner.test"), Type: layers.DNSTypeCNAME, Class: layers.DNSClassIN, CNAME: []byte("target.test")}}}
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, message.SerializeTo(b, gopacket.SerializeOptions{FixLengths: true}))
	wire := b.Bytes()
	var names []string
	require.True(t, VisitSelectionNames(wire, func(name string) { names = append(names, name) }))
	require.Equal(t, []string{"first.test", "SeLeCtEd.test", "owner.test", "target.test"}, names)
	badCNAME := append([]byte(nil), wire...)
	badCNAME[len(badCNAME)-1] = 0xc0
	for _, bad := range [][]byte{append(append([]byte(nil), wire...), 0), wire[:len(wire)-1], badCNAME} {
		calls := 0
		require.False(t, VisitSelectionNames(bad, func(string) { calls++ }))
		require.Zero(t, calls, "no early question may authorize a malformed later record")
	}
}

func TestPacketWireOnlyAcceptsOneCompleteOriginalMessage(t *testing.T) {
	for _, tcp := range []bool{false, true} {
		packet, _ := trackerPacket(t, false, tcp, 42000, []string{"selected.test"}, time.Unix(100, 0))
		wire, ok := PacketWire(packet)
		require.True(t, ok)
		require.True(t, ValidateWire(wire))
		packet.Metadata().Truncated = true
		_, ok = PacketWire(packet)
		require.False(t, ok)
		packet.Metadata().Truncated = false
		ip := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		ip.Flags = layers.IPv4MoreFragments
		_, ok = PacketWire(packet)
		require.False(t, ok)
		ip.Flags = 0
		if tcp {
			transport := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
			original := transport.Payload
			transport.Payload = append(append([]byte(nil), original...), original...)
			_, ok = PacketWire(packet)
			require.False(t, ok)
			transport.Payload = original[:len(original)-1]
			_, ok = PacketWire(packet)
			require.False(t, ok)
			transport.Payload = original
		} else {
			transport := packet.Layer(layers.LayerTypeUDP).(*layers.UDP)
			transport.Payload = append(transport.Payload, 0)
			transport.Length++
			_, ok = PacketWire(packet)
			require.False(t, ok)
		}
	}
}

func TestPacketWireUDPChecksIPEnvelopeWithoutRejectingLinkPadding(t *testing.T) {
	base, _ := trackerPacket(t, false, false, 42000, []string{"selected.test"}, time.Unix(100, 0))
	wire, ok := PacketWire(base)
	require.True(t, ok)
	for _, ipv6 := range []bool{false, true} {
		t.Run(map[bool]string{false: "ipv4", true: "ipv6-extension"}[ipv6], func(t *testing.T) {
			eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
			udp := &layers.UDP{SrcPort: 42000, DstPort: 53}
			var stack []gopacket.SerializableLayer
			offset := 14 + 20
			if ipv6 {
				eth.EthernetType = layers.EthernetTypeIPv6
				ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolIPv6Destination, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
				ext := &layers.IPv6Destination{Options: []*layers.IPv6DestinationOption{{OptionType: 1, OptionData: make([]byte, 4)}}}
				ext.NextHeader = layers.IPProtocolUDP
				require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
				stack = []gopacket.SerializableLayer{eth, ip, ext, udp}
				offset = 14 + 40 + 8
			} else {
				ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
				require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
				stack = []gopacket.SerializableLayer{eth, ip, udp}
			}
			decode := func(raw []byte) gopacket.Packet {
				packet := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
				packet.Metadata().CaptureInfo = gopacket.CaptureInfo{CaptureLength: len(raw), Length: len(raw)}
				return packet
			}
			b := gopacket.NewSerializeBuffer()
			require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, append(stack, gopacket.Payload(wire))...))
			raw := append([]byte(nil), b.Bytes()...)
			_, ok := PacketWire(decode(raw))
			require.True(t, ok)
			_, ok = PacketWire(decode(append(append([]byte(nil), raw...), make([]byte, 32)...)))
			require.True(t, ok, "link padding is outside IP envelope")
			require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, append(stack, gopacket.Payload(append(append([]byte(nil), wire...), 1, 2, 3, 4)))...))
			raw = append([]byte(nil), b.Bytes()...)
			binary.BigEndian.PutUint16(raw[offset+4:offset+6], uint16(8+len(wire)))
			_, ok = PacketWire(decode(raw))
			require.False(t, ok, "undeclared UDP tail remains inside IP envelope")
		})
	}
}
