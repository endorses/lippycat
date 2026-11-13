//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func exactHelloPacket(t *testing.T, payload []byte, ipv6, extension bool) gopacket.Packet {
	t.Helper()
	ip4 := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	ip6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
	tcp := &layers.TCP{SrcPort: 40000, DstPort: 443, ACK: true, Window: 65535}
	var first gopacket.LayerType
	var serial []gopacket.SerializableLayer
	if ipv6 {
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip6))
		first, serial = layers.LayerTypeIPv6, []gopacket.SerializableLayer{ip6}
	} else {
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip4))
		first, serial = layers.LayerTypeIPv4, []gopacket.SerializableLayer{ip4}
	}
	serial = append(serial, tcp, gopacket.Payload(payload))
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, serial...))
	raw := b.Bytes()
	if ipv6 && extension {
		raw = append([]byte(nil), raw[:40]...)
		raw[6] = byte(layers.IPProtocolIPv6Destination)
		raw = append(raw, byte(layers.IPProtocolTCP), 0, 1, 4, 0, 0, 0, 0)
		raw = append(raw, b.Bytes()[40:]...)
		binary.BigEndian.PutUint16(raw[4:6], uint16(len(raw)-40))
	}
	packet := gopacket.NewPacket(raw, first, gopacket.Default)
	return packet
}

func TestPacketHelloRequiresExactCompletePayload(t *testing.T) {
	p := NewParser()
	hello := clientHelloFixture(t)
	coalesced := append(append([]byte(nil), hello...), hello[5:]...)
	binary.BigEndian.PutUint16(coalesced[3:5], uint16(len(coalesced)-5))
	for _, tc := range []struct {
		name string
		wire []byte
	}{
		{"second handshake in record", coalesced},
		{"second record", append(append([]byte(nil), hello...), hello...)},
		{"partial next record", append(append([]byte(nil), hello...), 22, 3)},
		{"opaque record", append(append([]byte(nil), hello...), 23, 3, 3, 0, 1, 0xff)},
		{"unframed suffix", append(append([]byte(nil), hello...), 0xff)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NotNil(t, p.ParsePayload(tc.wire), "metadata hint remains prefix-oriented")
			require.True(t, p.RecognizesPayload(tc.wire))
			require.Nil(t, p.ParsePacketHello(exactHelloPacket(t, tc.wire, false, false)))
		})
	}
	for end := 0; end < len(hello); end++ {
		require.Nil(t, p.ParsePacketHello(exactHelloPacket(t, hello[:end], false, false)), "partial at %d", end)
	}
	for _, ipv6 := range []bool{false, true} {
		for _, extension := range []bool{false, true} {
			packet := exactHelloPacket(t, hello, ipv6, extension)
			metadata := p.ParsePacketHello(packet)
			require.NotNil(t, metadata)
			require.Equal(t, "example.com", metadata.SNI)
			require.NotEmpty(t, metadata.JA3Fingerprint)
			packet.Metadata().Truncated = true
			require.Nil(t, p.ParsePacketHello(packet))
			packet.Metadata().Truncated = false
			packet.Metadata().Length = len(packet.Data()) + 1
			packet.Metadata().CaptureLength = len(packet.Data())
			require.Nil(t, p.ParsePacketHello(packet))
		}
	}
}

func TestPacketHelloRejectsFragmentsAndPreservesLinkPadding(t *testing.T) {
	p := NewParser()
	hello := clientHelloFixture(t)
	packet := exactHelloPacket(t, hello, false, false)
	ip := packet.NetworkLayer().(*layers.IPv4)
	ip.Flags = layers.IPv4MoreFragments
	require.Nil(t, p.ParsePacketHello(packet))
	ip.Flags, ip.FragOffset = 0, 1
	require.Nil(t, p.ParsePacketHello(packet))
	packet = exactHelloPacket(t, hello, true, false)
	// Fragment headers are present even for an atomic fragment. They cannot
	// prove the unfragmented original needed by this packet-local shortcut.
	raw := append([]byte(nil), packet.Data()[:40]...)
	raw[6] = byte(layers.IPProtocolIPv6Fragment)
	raw = append(raw, byte(layers.IPProtocolTCP), 0, 0, 0, 0, 0, 0, 1)
	raw = append(raw, packet.Data()[40:]...)
	binary.BigEndian.PutUint16(raw[4:6], uint16(len(raw)-40))
	require.Nil(t, p.ParsePacketHello(gopacket.NewPacket(raw, layers.LayerTypeIPv6, gopacket.Default)))
	packet = exactHelloPacket(t, hello, false, false)
	raw = append(append([]byte(nil), packet.Data()...), make([]byte, 24)...)
	require.NotNil(t, p.ParsePacketHello(gopacket.NewPacket(raw, layers.LayerTypeIPv4, gopacket.Default)), "link padding is outside IP/TCP authority")
}
