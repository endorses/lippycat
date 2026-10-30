package vinterface

import (
	"encoding/binary"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func cookedV2IP(ipv6, vlan bool) ([]byte, []byte) {
	ip := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2}
	protocol := uint16(layers.EthernetTypeIPv4)
	if ipv6 {
		ip = make([]byte, 40)
		ip[0], ip[6], ip[7] = 0x60, 59, 64
		protocol = uint16(layers.EthernetTypeIPv6)
	}
	header := make([]byte, 20)
	binary.BigEndian.PutUint16(header[:2], protocol)
	binary.BigEndian.PutUint32(header[4:8], 17)
	binary.BigEndian.PutUint16(header[8:10], 1)
	header[11] = 6
	header[12], header[17] = 2, 1
	if vlan {
		binary.BigEndian.PutUint16(header[:2], uint16(layers.EthernetTypeDot1Q))
		header = append(header, 0, 7, byte(protocol>>8), byte(protocol))
	}
	return append(header, ip...), ip
}

func TestCookedV2VirtualInterfaceExtractsOnlyValidatedIPFraming(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, vlan := range []bool{false, true} {
			raw, ip := cookedV2IP(ipv6, vlan)
			before := append([]byte(nil), raw...)
			packet := &types.PacketDisplay{RawData: raw, LinkType: layers.LinkTypeLinuxSLL2}
			out, err := ConvertToIP(packet)
			require.NoError(t, err)
			require.Equal(t, ip, out)
			frame, err := ConvertToEthernet(packet)
			require.NoError(t, err)
			require.Equal(t, ip, frame[14:])
			protocol := layers.EthernetTypeIPv4
			if ipv6 {
				protocol = layers.EthernetTypeIPv6
			}
			require.EqualValues(t, protocol, binary.BigEndian.Uint16(frame[12:14]))
			require.Equal(t, before, raw)
		}
	}
	raw, ip := cookedV2IP(false, true)
	binary.BigEndian.PutUint16(raw[:2], uint16(layers.EthernetTypeQinQ))
	// Keep the inner tag and insert an outer tag selecting Dot1Q.
	stacked := append(append(append([]byte(nil), raw[:20]...), 0, 9, 0x81, 0), raw[20:]...)
	out, err := ConvertToIP(&types.PacketDisplay{RawData: stacked, LinkType: layers.LinkTypeLinuxSLL2})
	require.NoError(t, err)
	require.Equal(t, ip, out)
}

func TestCookedV2VirtualInterfaceRejectsOpaqueAndMalformedFrames(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"short cooked header", func(b []byte) []byte { return b[:19] }},
		{"reserved", func(b []byte) []byte { b[2] = 1; return b }},
		{"opaque hardware", func(b []byte) []byte { binary.BigEndian.PutUint16(b[8:10], 803); return b }},
		{"pseudo protocol", func(b []byte) []byte { binary.BigEndian.PutUint16(b[:2], 4); return b }},
		{"ARP with IP-looking payload", func(b []byte) []byte { binary.BigEndian.PutUint16(b[:2], uint16(layers.EthernetTypeARP)); return b }},
		{"unknown protocol", func(b []byte) []byte { binary.BigEndian.PutUint16(b[:2], 0x88b5); return b }},
		{"truncated VLAN", func(b []byte) []byte {
			binary.BigEndian.PutUint16(b[:2], uint16(layers.EthernetTypeDot1Q))
			return b[:23]
		}},
		{"IPv4 version mismatch", func(b []byte) []byte { b[20] = 0x65; return b }},
		{"IPv4 short header length", func(b []byte) []byte { b[20] = 0x44; return b }},
		{"IPv4 truncated packet", func(b []byte) []byte { b[23] = 30; return b }},
		{"IPv6 type with IPv4 payload", func(b []byte) []byte { binary.BigEndian.PutUint16(b[:2], uint16(layers.EthernetTypeIPv6)); return b }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := cookedV2IP(false, false)
			raw = tc.mutate(raw)
			before := append([]byte(nil), raw...)
			packet := &types.PacketDisplay{RawData: raw, LinkType: layers.LinkTypeLinuxSLL2}
			for _, convert := range []func(*types.PacketDisplay) ([]byte, error){ConvertToIP, ConvertToEthernet} {
				out, err := convert(packet)
				require.Error(t, err)
				require.Nil(t, out)
				require.Equal(t, before, raw)
			}
		})
	}
}
