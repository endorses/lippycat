//go:build hunter || tap || all

package hunter

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func selectorHelloRecord(kind byte, body []byte) []byte {
	handshake := append([]byte{kind, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append(binary.BigEndian.AppendUint16([]byte{22, 3, 3}, uint16(len(handshake))), handshake...)
}
func selectorClientHello(extensions []byte) []byte {
	body := binary.BigEndian.AppendUint16(nil, 0x0303)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0)
	if extensions != nil {
		body = binary.BigEndian.AppendUint16(body, uint16(len(extensions)))
		body = append(body, extensions...)
	}
	return selectorHelloRecord(1, body)
}
func selectorTLSPacket(t *testing.T, raw []byte) gopacket.Packet {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	tcp := &layers.TCP{SrcPort: 40000, DstPort: 443, ACK: true, PSH: true, Window: 65535}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload(raw)))
	return gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
}

func TestTLSSelectorsRejectPartialFieldsAndAcceptCompleteHellos(t *testing.T) {
	name := []byte("a.example")
	sni := binary.BigEndian.AppendUint16(nil, uint16(len(name)+3))
	sni = append(sni, 0)
	sni = binary.BigEndian.AppendUint16(sni, uint16(len(name)))
	sni = append(sni, name...)
	extension := binary.BigEndian.AppendUint16(nil, 0)
	extension = binary.BigEndian.AppendUint16(extension, uint16(len(sni)))
	extension = append(extension, sni...)
	malformed := append(append([]byte(nil), extension...), 0xff)
	duplicate := append(append([]byte(nil), extension...), extension...)
	// A malformed recognized vector after valid SNI must not retain that SNI.
	badVersions := append(append([]byte(nil), extension...), 0, 43, 0, 4, 2, 3, 4, 0)
	hash := fmt.Sprintf("%x", md5.Sum([]byte("771,4865,,,")))
	retryRandom, err := hex.DecodeString("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
	require.NoError(t, err)
	serverBody := binary.BigEndian.AppendUint16(nil, 0x0303)
	serverBody = append(serverBody, retryRandom...)
	serverBody = append(serverBody, 0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4)
	serverHash := fmt.Sprintf("%x", md5.Sum([]byte("771,4865,43")))
	for _, tc := range []struct {
		name    string
		raw     []byte
		kind    management.FilterType
		pattern string
		valid   bool
	}{
		{"valid SNI", selectorClientHello(extension), management.FilterType_FILTER_TLS_SNI, string(name), true},
		{"duplicate SNI", selectorClientHello(duplicate), management.FilterType_FILTER_TLS_SNI, string(name), false},
		{"trailing header after SNI", selectorClientHello(malformed), management.FilterType_FILTER_TLS_SNI, string(name), false},
		{"invalid vector after SNI", selectorClientHello(badVersions), management.FilterType_FILTER_TLS_SNI, string(name), false},
		{"absent extensions JA3", selectorClientHello(nil), management.FilterType_FILTER_TLS_JA3, hash, true},
		{"empty extensions JA3", selectorClientHello([]byte{}), management.FilterType_FILTER_TLS_JA3, hash, true},
		{"retry JA3S", selectorHelloRecord(2, serverBody), management.FilterType_FILTER_TLS_JA3S, serverHash, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filter, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			defer filter.Close()
			filter.UpdateFilters([]*management.Filter{{Id: "hello-selector", Enabled: true, Type: tc.kind, Pattern: tc.pattern}})
			matched, ids := filter.MatchPacketWithIDs(selectorTLSPacket(t, tc.raw))
			require.Equal(t, tc.valid, matched)
			if tc.valid {
				require.Equal(t, []string{"hello-selector"}, ids)
			} else {
				require.Empty(t, ids)
			}
		})
	}
}
