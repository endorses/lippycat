//go:build hunter || tap || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/detector"
	voipsignatures "github.com/endorses/lippycat/internal/pkg/detector/signatures/voip"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestSIPLiteralStarSelectionAndRejectedReplacement(t *testing.T) {
	app, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	defer app.Close()
	app.detector = detector.NewWithLimits(100, 100)
	app.detector.RegisterSignature(voipsignatures.NewSIPSignature())
	filter := &management.Filter{Id: "identity", Type: management.FilterType_FILTER_SIP_USER, Pattern: `\*31#*`, Enabled: true}
	require.NoError(t, app.UpdateFiltersChecked([]*management.Filter{filter}))
	payload := []byte("INVITE sip:*31#49123456789@carrier.test SIP/2.0\r\nFrom: <sip:*31#49123456789@carrier.test>;tag=1\r\nTo: <sip:bob@carrier.test>\r\nCall-ID: literal-star\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
	packet := mediaScopePacket(t, false, payload)
	matched, ids, proof := app.MatchPacketWithSelectionProof(packet)
	require.True(t, matched)
	require.Equal(t, []string{"identity"}, ids)
	require.Equal(t, []bool{true}, app.MatchBatch([]gopacket.Packet{packet}))
	event, err := sip.Parse(payload, sip.ParseOptions{})
	require.NoError(t, err)
	matcher, err := filtering.CompileSIPFilters([]*management.Filter{filter})
	require.NoError(t, err)
	shared, err := matcher.Match(event, "edge")
	require.NoError(t, err)
	require.Equal(t, ids, shared)
	for _, pattern := range []string{"31*#", `\q31#*`, "\x0031#*", `\*31#\`} {
		filter.Pattern = pattern
		require.Error(t, app.UpdateFiltersChecked([]*management.Filter{filter}), pattern)
		current, currentIDs := app.CurrentSelection(proof)
		require.True(t, current)
		require.Equal(t, ids, currentIDs)
		require.True(t, app.MatchPacket(packet))
	}
}
