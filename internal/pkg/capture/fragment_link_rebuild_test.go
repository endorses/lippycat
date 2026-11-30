package capture

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestFragmentReassemblyPreservesOuterLinkThroughCapture(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		family := uint32(layers.ProtocolFamilyIPv4)
		protocol := uint16(layers.EthernetTypeIPv4)
		ipHeader := 20
		if ipv6 {
			family, protocol, ipHeader = uint32(layers.ProtocolFamilyIPv6FreeBSD), uint16(layers.EthernetTypeIPv6), 40
		}
		qinq := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x88, 0xa8, 0xa1, 0x23, 0x81, 0, 0x74, 0x56}
		qinq = binary.BigEndian.AppendUint16(qinq, protocol)
		for _, tc := range []struct {
			name   string
			link   layers.LinkType
			prefix []byte
		}{
			{"QinQ", layers.LinkTypeEthernet, qinq},
			{"Loop", layers.LinkTypeLoop, binary.BigEndian.AppendUint32(nil, family)},
			{"Null", layers.LinkTypeNull, binary.LittleEndian.AppendUint32(nil, family)},
		} {
			t.Run(fmt.Sprintf("%s/ipv6=%v", tc.name, ipv6), func(t *testing.T) {
				// Both input records fit snaplen even when the reassembled QinQ
				// frame exceeds the 16-bit network length field.
				transport := bytes.Repeat([]byte{0x58}, 65515)
				binary.BigEndian.PutUint16(transport[:2], 40000)
				binary.BigEndian.PutUint16(transport[2:4], 5060)
				binary.BigEndian.PutUint16(transport[4:6], uint16(len(transport)))
				clear(transport[6:8])
				var frames [][]byte
				for i, piece := range [][]byte{transport[:1024], transport[1024:]} {
					offset := uint16(i * (1024 / 8))
					var fragment []byte
					if ipv6 {
						fragment = cookedIPv6Fragment(piece, offset, i == 0, layers.IPProtocolUDP)
					} else {
						fragment = cookedIPv4Fragment(t, piece, offset, i == 0)
					}
					frame := append(bytes.Clone(tc.prefix), fragment...)
					if tc.link == layers.LinkTypeEthernet && i == 0 {
						frame[0]++ // The completing frame supplies the link prefix.
					}
					frames = append(frames, frame)
				}
				check := func(t *testing.T, info PacketInfo, completed time.Time) {
					t.Helper()
					require.Equal(t, tc.link, info.LinkType)
					p := info.Packet
					require.Nil(t, p.ErrorLayer())
					require.Len(t, p.Data(), len(tc.prefix)+ipHeader+len(transport))
					require.Equal(t, tc.prefix, p.Data()[:len(tc.prefix)])
					require.True(t, completed.Equal(p.Metadata().Timestamp))
					require.Equal(t, len(p.Data()), p.Metadata().Length)
					require.Equal(t, len(p.Data()), p.Metadata().CaptureLength)
					udp, ok := p.TransportLayer().(*layers.UDP)
					require.True(t, ok)
					require.EqualValues(t, 5060, udp.DstPort)
					require.Equal(t, transport[8:], udp.Payload)
				}
				out := runFragmentCapture(t, frames, tc.link, CaptureOptions{ReassembleIPFragments: true})
				require.Len(t, out, 1)
				check(t, out[0], time.Unix(1700000001, 123000))

				path := filepath.Join(t.TempDir(), "fragments.pcap")
				require.NoError(t, os.WriteFile(path, provenanceCapture(t, tc.link, frames, false, false), 0600))
				cursor, err := newOfflineCursor(t.Context(), offlineTestDevices(t, path)[0], "", 0)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, cursor.Close()) })
				info, err := cursor.Next(t.Context())
				require.NoError(t, err)
				check(t, info, time.Unix(101, 123456000))
			})
		}
	}
}

func TestOuterIPPrefixStopsBeforeTunnelVLAN(t *testing.T) {
	inner := espCacheVLAN(t, multidomainUDP(t, layers.LinkTypeEthernet, 5060, "inner payload"), 73)
	raw := espCacheVXLAN(t, inner, 42, "192.0.2.1")
	packet := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
	require.NotNil(t, packet.Layer(layers.LayerTypeDot1Q))
	prefix, ok := outerIPPrefix(packet, layers.LinkTypeEthernet)
	require.True(t, ok)
	require.Equal(t, raw[:14], prefix)
	_, ok = outerIPPrefix(packet, layers.LinkTypeLoop)
	require.False(t, ok)
}

func TestShortReassembledEthernetRetainsZeroPadding(t *testing.T) {
	transport := []byte{0x13, 0xc4, 0x13, 0xc4, 0, 9, 0, 0, 'x'}
	prefix := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 8, 0}
	first := append(bytes.Clone(prefix), cookedIPv4Fragment(t, transport[:8], 0, true)...)
	last := append(bytes.Clone(prefix), cookedIPv4Fragment(t, transport[8:], 1, false)...)
	// Physical padding of the completing record does not belong to the IP datagram.
	last = append(last, bytes.Repeat([]byte{0x55}, 60-len(last))...)
	out := runFragmentCapture(t, [][]byte{first, last}, layers.LinkTypeEthernet, CaptureOptions{ReassembleIPFragments: true})
	require.Len(t, out, 1)
	p := out[0].Packet
	require.Len(t, p.Data(), 60)
	require.Equal(t, prefix, p.Data()[:14])
	require.Equal(t, transport, p.NetworkLayer().LayerPayload())
	require.Equal(t, make([]byte, 60-14-20-len(transport)), p.Data()[14+20+len(transport):])
}
