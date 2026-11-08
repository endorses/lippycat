package capture

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/ip4defrag"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

// Use nonzero unused address bytes and a reported length greater than the stored
// prefix. Rebuilding by serializing only the address slice would lose facts.
func cookedRebuildPrefix(link layers.LinkType, ipv6, vlan bool) []byte {
	protocol := layers.EthernetTypeIPv4
	if ipv6 {
		protocol = layers.EthernetTypeIPv6
	}
	outerProtocol := protocol
	if vlan {
		outerProtocol = layers.EthernetTypeDot1Q
	}
	var prefix []byte
	if link == layers.LinkTypeLinuxSLL2 {
		prefix = make([]byte, 20)
		binary.BigEndian.PutUint16(prefix[:2], uint16(outerProtocol))
		binary.BigEndian.PutUint32(prefix[4:8], 123456)
		binary.BigEndian.PutUint16(prefix[8:10], 1)
		prefix[10], prefix[11] = byte(layers.LinuxSLLPacketTypeOutgoing), 20
		copy(prefix[12:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	} else {
		prefix = make([]byte, 16)
		binary.BigEndian.PutUint16(prefix[:2], uint16(layers.LinuxSLLPacketTypeOutgoing))
		binary.BigEndian.PutUint16(prefix[2:4], 1)
		binary.BigEndian.PutUint16(prefix[4:6], 20)
		copy(prefix[6:14], []byte{1, 2, 3, 4, 5, 6, 7, 8})
		binary.BigEndian.PutUint16(prefix[14:], uint16(outerProtocol))
	}
	if vlan {
		prefix = append(prefix, 0xb0, 42, byte(protocol>>8), byte(protocol))
	}
	return prefix
}

func cookedRebuildPacket(t *testing.T, prefix, network []byte, link layers.LinkType) gopacket.Packet {
	t.Helper()
	packet := gopacket.NewPacket(append(append([]byte(nil), prefix...), network...), link, gopacket.Default)
	packet.Metadata().Timestamp = time.Unix(12345, 567891)
	packet.Metadata().InterfaceIndex = 17
	packet.Metadata().CaptureLength = len(packet.Data())
	packet.Metadata().Length = len(packet.Data())
	return packet
}

func cookedIPv4Fragment(t *testing.T, payload []byte, offset uint16, more bool) []byte {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Id: 42, FragOffset: offset, Protocol: layers.IPProtocolUDP,
		SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	if more {
		ip.Flags = layers.IPv4MoreFragments
	}
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, gopacket.Payload(payload)))
	return buffer.Bytes()
}

func cookedIPv6Fragment(payload []byte, offset uint16, more bool, next layers.IPProtocol) []byte {
	frame := make([]byte, 48+len(payload))
	frame[0], frame[6], frame[7] = 0x60, byte(layers.IPProtocolIPv6Fragment), 64
	binary.BigEndian.PutUint16(frame[4:6], uint16(8+len(payload)))
	copy(frame[8:24], net.ParseIP("2001:db8::1").To16())
	copy(frame[24:40], net.ParseIP("2001:db8::2").To16())
	frame[40] = byte(next)
	bits := offset << 3
	if more {
		bits |= 1
	}
	binary.BigEndian.PutUint16(frame[42:44], bits)
	binary.BigEndian.PutUint32(frame[44:48], 42)
	copy(frame[48:], payload)
	return frame
}

func assertCookedDerived(t *testing.T, original, derived gopacket.Packet, prefix, transport []byte, ipv6 bool) {
	t.Helper()
	require.NotSame(t, original, derived)
	require.Nil(t, derived.ErrorLayer())
	require.NotNil(t, derived.LinkLayer())
	require.NotNil(t, derived.TransportLayer())
	require.Equal(t, prefix, derived.Data()[:len(prefix)])
	require.Equal(t, transport, derived.NetworkLayer().LayerPayload())
	require.Equal(t, original.Metadata().Timestamp, derived.Metadata().Timestamp)
	require.Equal(t, original.Metadata().InterfaceIndex, derived.Metadata().InterfaceIndex)
	require.Equal(t, len(derived.Data()), derived.Metadata().CaptureLength)
	require.Equal(t, len(derived.Data()), derived.Metadata().Length)
	if ipv6 {
		ip := derived.NetworkLayer().(*layers.IPv6)
		require.Equal(t, len(transport), int(ip.Length))
		require.Equal(t, layers.IPProtocolUDP, ip.NextHeader)
	} else {
		ip := derived.NetworkLayer().(*layers.IPv4)
		require.Equal(t, len(transport)+int(ip.IHL)*4, int(ip.Length))
		require.Zero(t, ip.FragOffset)
		require.Zero(t, ip.Flags&layers.IPv4MoreFragments)
	}
}

func TestCookedReassemblyPreservesCompletingFramePrefix(t *testing.T) {
	transport := []byte{0x13, 0xc4, 0x13, 0xc4, 0, 24, 0, 0, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p'}
	for _, link := range []layers.LinkType{layers.LinkTypeLinuxSLL, layers.LinkTypeLinuxSLL2} {
		for _, vlan := range []bool{false, true} {
			for _, ipv6 := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/vlan=%v/ipv6=%v", link, vlan, ipv6), func(t *testing.T) {
					prefix := cookedRebuildPrefix(link, ipv6, vlan)
					var first, last gopacket.Packet
					var derived gopacket.Packet
					if ipv6 {
						first = cookedRebuildPacket(t, prefix, cookedIPv6Fragment(transport[:16], 0, true, layers.IPProtocolUDP), link)
						last = cookedRebuildPacket(t, prefix, cookedIPv6Fragment(transport[16:], 2, false, layers.IPProtocolUDP), link)
						d := NewIPv6Defragmenter()
						ip, err := d.DefragIPv6WithTimestamp(first.NetworkLayer().(*layers.IPv6), first.Layer(layers.LayerTypeIPv6Fragment).(*layers.IPv6Fragment), first.Metadata().Timestamp)
						require.NoError(t, err)
						require.Nil(t, ip)
						ip, err = d.DefragIPv6WithTimestamp(last.NetworkLayer().(*layers.IPv6), last.Layer(layers.LayerTypeIPv6Fragment).(*layers.IPv6Fragment), last.Metadata().Timestamp)
						require.NoError(t, err)
						require.NotNil(t, ip)
						derived = rebuildReassembledIPv6Packet(last, ip, link)
					} else {
						first = cookedRebuildPacket(t, prefix, cookedIPv4Fragment(t, transport[:16], 0, true), link)
						last = cookedRebuildPacket(t, prefix, cookedIPv4Fragment(t, transport[16:], 2, false), link)
						d := ip4defrag.NewIPv4Defragmenter()
						ip, err := d.DefragIPv4WithTimestamp(first.NetworkLayer().(*layers.IPv4), first.Metadata().Timestamp)
						require.NoError(t, err)
						require.Nil(t, ip)
						ip, err = d.DefragIPv4WithTimestamp(last.NetworkLayer().(*layers.IPv4), last.Metadata().Timestamp)
						require.NoError(t, err)
						require.NotNil(t, ip)
						derived = rebuildReassembledPacket(last, ip, link)
					}
					assertCookedDerived(t, last, derived, prefix, transport, ipv6)
					if link == layers.LinkTypeLinuxSLL2 {
						require.Equal(t, uint32(123456), derived.LinkLayer().(*layers.LinuxSLL2).InterfaceIndex)
					}
				})
			}
		}
	}
}

func TestCookedRebuildRejectsMalformedOrMismatchedFraming(t *testing.T) {
	network := cookedIPv4Fragment(t, make([]byte, 8), 0, false)
	for _, tc := range []struct {
		name    string
		prefix  []byte
		network []byte
		link    layers.LinkType
	}{
		{"wrong-version", cookedRebuildPrefix(layers.LinkTypeLinuxSLL2, false, true), append([]byte{0x65}, network[1:]...), layers.LinkTypeLinuxSLL2},
		{"short-network", cookedRebuildPrefix(layers.LinkTypeLinuxSLL2, false, false), network[:10], layers.LinkTypeLinuxSLL2},
		{"mismatched-link", cookedRebuildPrefix(layers.LinkTypeLinuxSLL, false, true), network, layers.LinkTypeLinuxSLL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := cookedRebuildPacket(t, tc.prefix, tc.network, tc.link)
			reassembled := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
			reassembled.Payload = make([]byte, 8)
			require.Same(t, original, rebuildReassembledPacket(original, reassembled, layers.LinkTypeLinuxSLL2))
		})
	}
}

func TestCookedESPNullPreservesFramingAndEffectiveLengths(t *testing.T) {
	transport := []byte{0x13, 0xc4, 0x13, 0xc4, 0, 16, 0, 0, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'}
	for _, link := range []layers.LinkType{layers.LinkTypeLinuxSLL, layers.LinkTypeLinuxSLL2} {
		for _, vlan := range []bool{false, true} {
			for _, fragmented := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/vlan=%v/fragment=%v", link, vlan, fragmented), func(t *testing.T) {
					prefix := cookedRebuildPrefix(link, true, vlan)
					ethernetFrame := buildESPNullIPv6Packet(42, transport, 17, 2, 12)
					network := ethernetFrame[14:]
					if fragmented {
						network = cookedIPv6Fragment(network[40:], 0, false, layers.IPProtocolESP)
					}
					original := cookedRebuildPacket(t, prefix, network, link)
					require.Nil(t, original.ErrorLayer())
					spis := newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute)
					var derived gopacket.Packet
					var ok bool
					if fragmented {
						derived, ok = decapsulateIPv6FragmentESPWithCachesConfig(original, spis, newTTLCache[espFragmentKey, ipv6FragInfo](time.Minute), true, 12)
					} else {
						derived, ok = decapsulateESPNullWithCacheConfig(original, spis, true, 12)
					}
					require.True(t, ok)
					assertCookedDerived(t, original, derived, prefix, transport, true)
					require.True(t, bytes.Equal(prefix, original.Data()[:len(prefix)]))
				})
			}
		}
	}
}

func TestCookedRebuildPreservesUnusedAddressBytesAndStackedVLAN(t *testing.T) {
	for _, link := range []layers.LinkType{layers.LinkTypeLinuxSLL, layers.LinkTypeLinuxSLL2} {
		prefix := cookedRebuildPrefix(link, false, true)
		// Make the first VLAN point to another VLAN, preserving both tag bytes.
		prefix[len(prefix)-2], prefix[len(prefix)-1] = 0x81, 0
		prefix = append(prefix, 0x60, 43, 0x08, 0)
		// Stored bytes beyond a short reported address are still original framing.
		if link == layers.LinkTypeLinuxSLL2 {
			prefix[11] = 6
		} else {
			binary.BigEndian.PutUint16(prefix[4:6], 6)
		}
		original := cookedRebuildPacket(t, prefix, cookedIPv4Fragment(t, make([]byte, 8), 1, false), link)
		reassembled := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
		reassembled.Payload = []byte{0x13, 0xc4, 0x13, 0xc4, 0, 8, 0, 0}
		derived := rebuildReassembledPacket(original, reassembled, link)
		assertCookedDerived(t, original, derived, prefix, reassembled.Payload, false)
	}
}

func TestCookedESPNullRejectsMalformedOuterHeader(t *testing.T) {
	transport := []byte{0x13, 0xc4, 0x13, 0xc4, 0, 16, 0, 0, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'}
	for _, fragmented := range []bool{false, true} {
		prefix := cookedRebuildPrefix(layers.LinkTypeLinuxSLL2, true, true)
		network := buildESPNullIPv6Packet(42, transport, 17, 2, 12)[14:]
		if fragmented {
			network = cookedIPv6Fragment(network[40:], 0, false, layers.IPProtocolESP)
		}
		network[0] = 0x40 // gopacket can still install an IPv6 object for a wrong version.
		original := cookedRebuildPacket(t, prefix, network, layers.LinkTypeLinuxSLL2)
		spis := newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute)
		var derived gopacket.Packet
		var ok bool
		if fragmented {
			derived, ok = decapsulateIPv6FragmentESPWithCachesConfig(original, spis, newTTLCache[espFragmentKey, ipv6FragInfo](time.Minute), true, 12)
		} else {
			derived, ok = decapsulateESPNullWithCacheConfig(original, spis, true, 12)
		}
		require.False(t, ok)
		require.Same(t, original, derived)
	}
}
