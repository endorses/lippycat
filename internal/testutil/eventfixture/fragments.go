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
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	v4 := &layers.IPv4{Version: 4, TTL: 64, Id: id, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	v6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
	var netLayer gopacket.NetworkLayer = v4
	if ipv6 {
		eth.EthernetType, netLayer = layers.EthernetTypeIPv6, v6
	}
	udp := &layers.UDP{SrcPort: layers.UDPPort(port), DstPort: layers.UDPPort(port)}
	require.NoError(t, udp.SetNetworkLayerForChecksum(netLayer))
	datagram := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(datagram, options, udp, gopacket.Payload(message)))
	const split = 64
	whole := datagram.Bytes()
	require.Greater(t, len(whole), split)
	var frames [2][]byte
	for i, part := range [][]byte{whole[:split], whole[split:]} {
		buffer := gopacket.NewSerializeBuffer()
		if ipv6 {
			header := [8]byte{byte(layers.IPProtocolUDP)}
			if i == 0 {
				header[3] = 1
			} else {
				binary.BigEndian.PutUint16(header[2:4], split)
			}
			binary.BigEndian.PutUint32(header[4:], uint32(id))
			v6.NextHeader = layers.IPProtocolIPv6Fragment
			payload := append(header[:], part...)
			require.NoError(t, gopacket.SerializeLayers(buffer, options, eth, v6, gopacket.Payload(payload)))
		} else {
			if i == 0 {
				v4.Flags = layers.IPv4MoreFragments
			} else {
				v4.Flags, v4.FragOffset = 0, split/8
			}
			require.NoError(t, gopacket.SerializeLayers(buffer, options, eth, v4, gopacket.Payload(part)))
		}
		frames[i] = buffer.Bytes()
	}
	return frames
}
