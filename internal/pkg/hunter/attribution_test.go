//go:build hunter || tap || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/detector"
	voipsignatures "github.com/endorses/lippycat/internal/pkg/detector/signatures/voip"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestIPAttributionIncludesEveryMatchingPredicate(t *testing.T) {
	for _, tc := range []struct {
		name     string
		v6       bool
		patterns []string
	}{
		{"IPv4", false, []string{"192.0.2.10", "192.0.2.10", "192.0.2.0/24", "192.0.2.0/24", "192.0.0.0/16", "0.0.0.0/0", "198.51.100.20"}},
		{"IPv6", true, []string{"2001:db8:1::10", "2001:db8:1::10", "2001:db8:1::/64", "2001:db8:1::/64", "2001:db8::/32", "::/0", "2001:db8:2::20"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			var filters []*management.Filter
			var expected []string
			for i, pattern := range tc.patterns {
				id := string(rune('a' + i))
				filters = append(filters, &management.Filter{Id: id, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: pattern, Enabled: true})
				expected = append(expected, id)
			}
			af.UpdateFilters(filters)
			packet := mediaScopePacket(t, tc.v6, rtpPayloadContainingSIPIdentity())
			matched, ids := af.MatchPacketWithIDs(packet)
			require.True(t, matched)
			require.ElementsMatch(t, expected, ids)
			matched, ids = af.MatchPacketLevelWithIDs(packet)
			require.True(t, matched)
			require.ElementsMatch(t, expected, ids)
			require.True(t, af.MatchPacket(packet))
			require.Equal(t, []bool{true, true}, af.MatchBatch([]gopacket.Packet{packet, packet}))
			_, _, proof := af.MatchPacketWithSelectionProof(packet)
			require.Len(t, proof, len(expected), "every selecting purpose needs retained evidence")
			af.UpdateFilters(filters[1:])
			valid, remaining := af.CurrentSelection(proof)
			require.True(t, valid)
			require.ElementsMatch(t, expected[1:], remaining)
		})
	}
}

func TestPhoneAttributionIncludesDuplicateAndOverlappingSuffixes(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	// Own this fixture's flow state so the same tuple in a media test cannot
	// supply cached classification to a different observation.
	af.detector = detector.NewWithLimits(100, 100)
	af.detector.RegisterSignature(voipsignatures.NewSIPSignature())
	af.UpdateFilters([]*management.Filter{
		{Id: "full-first", Type: management.FilterType_FILTER_PHONE_NUMBER, Pattern: "49123456789", Enabled: true},
		{Id: "full-second", Type: management.FilterType_FILTER_PHONE_NUMBER, Pattern: "49123456789", Enabled: true},
		{Id: "short-suffix", Type: management.FilterType_FILTER_PHONE_NUMBER, Pattern: "9123456789", Enabled: true},
		{Id: "unmatched", Type: management.FilterType_FILTER_PHONE_NUMBER, Pattern: "49111111111", Enabled: true},
		{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true},
	})
	payload := []byte("INVITE sip:+49123456789@carrier.test SIP/2.0\r\nFrom: <sip:+49123456789@carrier.test>;tag=1\r\nTo: <sip:+49123456789@carrier.test>\r\nCall-ID: attribution\r\n\r\n")
	require.ElementsMatch(t, []string{"full-first", "full-second", "short-suffix"}, af.matchWithCPUAndReturnIDs(payload), "repeated identity headers must not duplicate IDs or suppress another matching suffix")
	packet := mediaScopePacket(t, false, payload)
	matched, ids := af.MatchPacketWithIDs(packet)
	require.True(t, matched)
	require.ElementsMatch(t, []string{"full-first", "full-second", "short-suffix", "ip"}, ids)
	require.True(t, af.MatchPacket(packet))
	require.Equal(t, []bool{true, true}, af.MatchBatch([]gopacket.Packet{packet, packet}))
}
