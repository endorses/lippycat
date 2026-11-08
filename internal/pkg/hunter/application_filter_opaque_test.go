//go:build hunter || tap || all

package hunter

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestOpaquePacketOnlyMatchesValidatedOuterIP(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	ordinary := mediaScopePacket(t, false, []byte("INVITE sip:synthetic-user@example.invalid SIP/2.0\r\nFrom: <sip:synthetic-user@example.invalid>\r\n\r\n"))
	// An unsupported IPv4 encapsulation must not allow identity scanning through
	// Packet.Data, even when the bytes happen to contain a selecting SIP user.
	raw := append([]byte(nil), ordinary.Data()...)
	raw[9] = byte(layers.IPProtocolIPv6)
	view, err := packetview.Apply(raw, layers.LinkTypeIPv4, packetview.Recipe{Version: 1})
	require.NoError(t, err)
	require.NotEqual(t, packetview.Terminal, view.Status)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{
		{Id: "sip", Type: management.FilterType_FILTER_SIP_USER, Pattern: "synthetic-user", Enabled: true},
		{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true},
	}))
	matched, ids := af.MatchPacketWithIDs(view.Packet)
	require.True(t, matched)
	require.Equal(t, []string{"ip"}, ids)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "sip", Type: management.FilterType_FILTER_SIP_USER, Pattern: "synthetic-user", Enabled: true}}))
	matched, ids = af.MatchPacketWithIDs(view.Packet)
	require.False(t, matched)
	require.Empty(t, ids)
}
