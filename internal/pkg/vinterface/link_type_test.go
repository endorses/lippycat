package vinterface

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestVirtualInterfaceRejectsWideUnknownFramingWithoutInspectingPayload(t *testing.T) {
	// A valid-looking IP header must not turn unsupported physical framing into
	// raw IP merely because its first nibble resembles a network-layer version.
	ipv4 := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2}
	for _, code := range []uint32{256, 277, 65535, 65536, ^uint32(0)} {
		for _, convert := range []struct {
			name string
			fn   func(*types.PacketDisplay) ([]byte, error)
		}{{"IP", ConvertToIP}, {"Ethernet", ConvertToEthernet}} {
			t.Run(fmt.Sprintf("%s/%d", convert.name, code), func(t *testing.T) {
				raw := append([]byte(nil), ipv4...)
				before := append([]byte(nil), raw...)
				packet := &types.PacketDisplay{RawData: raw, LinkType: layers.LinkType(code)}
				output, err := convert.fn(packet)
				require.ErrorContains(t, err, fmt.Sprintf("link type %d", code))
				require.Nil(t, output)
				require.Equal(t, before, raw)
				require.EqualValues(t, code, packet.LinkType)
			})
		}
	}
}

func TestVirtualInterfaceRetainsLegacyRawIPLinkTypes(t *testing.T) {
	for _, link := range []layers.LinkType{layers.LinkTypeRaw, layers.LinkTypeIPv4, layers.LinkTypeIPv6, 255} {
		version := byte(4)
		if link == layers.LinkTypeIPv6 {
			version = 6
		}
		raw := make([]byte, 40)
		raw[0] = version << 4
		before := append([]byte(nil), raw...)
		packet := &types.PacketDisplay{RawData: raw, LinkType: link}
		ip, err := ConvertToIP(packet)
		require.NoError(t, err)
		require.Equal(t, raw, ip)
		ethernet, err := ConvertToEthernet(packet)
		require.NoError(t, err)
		require.Len(t, ethernet, 14+len(raw))
		require.True(t, bytes.Equal(raw, ethernet[14:]))
		require.Equal(t, before, raw)
	}
}
