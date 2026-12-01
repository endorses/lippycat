package eventfixture

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func SIPFragmentFrames(t *testing.T, ipv6 bool, id uint16, user string) [2][]byte {
	t.Helper()
	message := DialogMessage(user, user+"-fragmented", "INVITE sip:peer@example.invalid SIP/2.0", "", "z9hG4bK-"+user, "1 INVITE", "", AudioSDP("192.0.2.1", 10000))
	return UDPFragmentFrames(t, ipv6, id, 5060, message)
}

func UDPFragmentFrames(t *testing.T, ipv6 bool, id, port uint16, message []byte) [2][]byte {
	t.Helper()
	eth, ipv4, ip6 := fragmentFixtureHeaders(ipv6, id, layers.IPProtocolUDP)
	udp := &layers.UDP{SrcPort: layers.UDPPort(port), DstPort: layers.UDPPort(port)}
	require.NoError(t, udp.SetNetworkLayerForChecksum(fragmentFixtureNetwork(ipv4, ip6)))
	datagram := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(datagram, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, udp, gopacket.Payload(message)))
	return fragmentFixtureFrames(t, eth, ipv4, ip6, id, layers.IPProtocolUDP, datagram.Bytes())
}

func TCPFragmentFrames(t *testing.T, ipv6 bool, id uint16, sequence uint32, payload []byte) [2][]byte {
	t.Helper()
	eth, ipv4, ip6 := fragmentFixtureHeaders(ipv6, id, layers.IPProtocolTCP)
	segment := tcpFragmentFixtureSegment(t, fragmentFixtureNetwork(ipv4, ip6), sequence, payload)
	return fragmentFixtureFrames(t, eth, ipv4, ip6, id, layers.IPProtocolTCP, segment)
}

func TCPFragmentFixtureWholeFrame(t *testing.T, ipv6 bool, id uint16, sequence uint32, payload []byte) []byte {
	t.Helper()
	eth, ipv4, ip6 := fragmentFixtureHeaders(ipv6, id, layers.IPProtocolTCP)
	network := fragmentFixtureNetwork(ipv4, ip6)
	segment := tcpFragmentFixtureSegment(t, network, sequence, payload)
	var ip gopacket.SerializableLayer = ipv4
	if ip6 != nil {
		ip = ip6
	}
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, gopacket.Payload(segment)))
	return buffer.Bytes()
}

func tcpFragmentFixtureSegment(t *testing.T, network gopacket.NetworkLayer, sequence uint32, payload []byte) []byte {
	t.Helper()
	tcp := &layers.TCP{SrcPort: 5060, DstPort: 5060, Seq: sequence, ACK: true, PSH: true, Window: 4096}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(network))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, tcp, gopacket.Payload(payload)))
	return buffer.Bytes()
}

func fragmentFixtureHeaders(ipv6 bool, id uint16, protocol layers.IPProtocol) (*layers.Ethernet, *layers.IPv4, *layers.IPv6) {
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	if ipv6 {
		eth.EthernetType = layers.EthernetTypeIPv6
		return eth, nil, &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: protocol, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
	}
	return eth, &layers.IPv4{Version: 4, TTL: 64, Id: id, Protocol: protocol, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}, nil
}

func fragmentFixtureNetwork(ipv4 *layers.IPv4, ip6 *layers.IPv6) gopacket.NetworkLayer {
	if ip6 != nil {
		return ip6
	}
	return ipv4
}

func fragmentFixtureFrames(t *testing.T, eth *layers.Ethernet, ipv4 *layers.IPv4, ip6 *layers.IPv6, id uint16, protocol layers.IPProtocol, whole []byte) [2][]byte {
	t.Helper()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	const split = 64
	require.Greater(t, len(whole), split)
	var frames [2][]byte
	for i, part := range [][]byte{whole[:split], whole[split:]} {
		buffer := gopacket.NewSerializeBuffer()
		if ip6 != nil {
			header := [8]byte{byte(protocol)}
			if i == 0 {
				header[3] = 1
			} else {
				binary.BigEndian.PutUint16(header[2:4], split)
			}
			binary.BigEndian.PutUint32(header[4:], uint32(id))
			ip6.NextHeader = layers.IPProtocolIPv6Fragment
			payload := append(header[:], part...)
			require.NoError(t, gopacket.SerializeLayers(buffer, options, eth, ip6, gopacket.Payload(payload)))
		} else {
			if i == 0 {
				ipv4.Flags = layers.IPv4MoreFragments
			} else {
				ipv4.Flags, ipv4.FragOffset = 0, split/8
			}
			require.NoError(t, gopacket.SerializeLayers(buffer, options, eth, ipv4, gopacket.Payload(part)))
		}
		frames[i] = buffer.Bytes()
	}
	return frames
}
