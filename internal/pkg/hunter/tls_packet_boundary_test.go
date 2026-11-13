//go:build hunter || all

package hunter

import (
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestTLSSelectorsDoNotAuthorizeAnUnexaminedPacketSuffix(t *testing.T) {
	hello := selectorClientHello(nil)
	coalesced := append(append([]byte(nil), hello...), hello[5:]...)
	binary.BigEndian.PutUint16(coalesced[3:5], uint16(len(coalesced)-5))
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"coalesced handshakes", coalesced},
		{"coalesced records", append(append([]byte(nil), hello...), hello...)},
		{"incomplete next record", append(append([]byte(nil), hello...), 22, 3)},
		{"opaque next record", append(append([]byte(nil), hello...), 23, 3, 3, 0, 1, 0xff)},
		{"unframed trailing byte", append(append([]byte(nil), hello...), 0xff)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			defer af.Close()
			filters := []*management.Filter{{Id: "tls-first", Enabled: true, Type: management.FilterType_FILTER_TLS_JA3, Pattern: fmt.Sprintf("%x", md5.Sum([]byte("771,4865,,,")))}}
			require.NoError(t, af.UpdateFiltersChecked(filters))
			packet := selectorTLSPacket(t, tc.raw)
			matched, ids := af.MatchPacketWithIDs(packet)
			require.False(t, matched)
			require.Empty(t, ids)
			// Packet-local refusal must preserve independently captured IP
			// permission and must not attach the unavailable TLS predicate.
			filters = append(filters, &management.Filter{Id: "direct-ip", Enabled: true, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1"})
			require.NoError(t, af.UpdateFiltersChecked(filters))
			matched, ids = af.MatchPacketWithIDs(packet)
			require.True(t, matched)
			require.Equal(t, []string{"direct-ip"}, ids)
		})
	}
}

func TestTLSSelectorsRejectTruncatedOrFragmentedOriginals(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	defer af.Close()
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "tls", Enabled: true, Type: management.FilterType_FILTER_TLS_JA3, Pattern: fmt.Sprintf("%x", md5.Sum([]byte("771,4865,,,")))}}))
	packet := selectorTLSPacket(t, selectorClientHello(nil))
	matched, _ := af.MatchPacketWithIDs(packet)
	require.True(t, matched)
	packet.Metadata().Truncated = true
	matched, _ = af.MatchPacketWithIDs(packet)
	require.False(t, matched)
	packet.Metadata().Truncated = false
	packet.NetworkLayer().(*layers.IPv4).Flags = layers.IPv4MoreFragments
	matched, _ = af.MatchPacketWithIDs(packet)
	require.False(t, matched)
}
