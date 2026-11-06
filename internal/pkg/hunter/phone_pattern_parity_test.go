//go:build hunter || tap || all

package hunter

import (
	"fmt"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/ahocorasick"
	"github.com/endorses/lippycat/internal/pkg/detector"
	voipsignatures "github.com/endorses/lippycat/internal/pkg/detector/signatures/voip"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestPhoneConfiguredNormalizationMatchesSharedSIPCompiler(t *testing.T) {
	payload := []byte("INVITE sip:+49123456789@carrier.test SIP/2.0\r\nFrom: <sip:+49123456789@carrier.test>;tag=1\r\nTo: <sip:+49123456789@carrier.test>\r\nCall-ID: phone-parity\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
	event, err := sip.Parse(payload, sip.ParseOptions{})
	require.NoError(t, err)
	for _, tc := range []struct {
		pattern string
		matched bool
	}{
		{"49123456789", true}, {"+49123456789", true}, {"0049123456789", true}, {"01149123456789", true},
		{"tel:+49 123-456789", true}, {"sip:+49123456789@carrier.test", true}, {"sips:0049123456789@carrier.test;tag=xyz", true},
		{"tel:+49123456789;ext=23", true}, {"sip:+49123456789;user=phone@host", true},
		{"9123456789", true}, {"6789", false}, {"*6789", true}, {"*1234*", true}, {"+49*", true}, {"*", true},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			app, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(app.Close)
			app.detector = detector.NewWithLimits(100, 100)
			app.detector.RegisterSignature(voipsignatures.NewSIPSignature())
			filter := &management.Filter{Id: "phone", Type: management.FilterType_FILTER_PHONE_NUMBER, Pattern: tc.pattern, Enabled: true}
			require.NoError(t, app.UpdateFiltersChecked([]*management.Filter{filter}))
			matcher, err := filtering.CompileSIPFilters([]*management.Filter{filter})
			require.NoError(t, err)
			sharedIDs, err := matcher.Match(event, "edge")
			require.NoError(t, err)
			expected := []string(nil)
			if tc.matched {
				expected = []string{"phone"}
			}
			require.ElementsMatch(t, expected, sharedIDs)
			if tc.pattern == "*" {
				unrelated := mediaScopePacket(t, true, []byte("GET / HTTP/1.1\r\nHost: unrelated.test\r\n\r\n"))
				require.False(t, app.MatchPacket(unrelated), "phone wildcard selects SIP identities, not arbitrary payloads")
				unrelatedMatch, unrelatedIDs := app.MatchPacketWithIDs(unrelated)
				require.False(t, unrelatedMatch)
				require.Empty(t, unrelatedIDs)
				require.Equal(t, []bool{false}, app.MatchBatch([]gopacket.Packet{unrelated}))
				unrelatedMatch, unrelatedIDs, unrelatedProof := app.MatchPacketWithSelectionProof(unrelated)
				require.False(t, unrelatedMatch)
				require.Empty(t, unrelatedIDs)
				require.Empty(t, unrelatedProof)
			}
			packet := mediaScopePacket(t, false, payload)
			matched, ids := app.MatchPacketWithIDs(packet)
			require.Equal(t, tc.matched, matched)
			require.ElementsMatch(t, sharedIDs, ids)
			require.Equal(t, tc.matched, app.MatchPacket(packet))
			mediaMatched, mediaIDs := app.MatchPacketLevelWithIDs(packet)
			require.False(t, mediaMatched)
			require.Empty(t, mediaIDs, "phone wildcard cannot become media-level selection")
			require.Equal(t, []bool{tc.matched}, app.MatchBatch([]gopacket.Packet{packet}))
			matched, ids, proof := app.MatchPacketWithSelectionProof(packet)
			require.Equal(t, tc.matched, matched)
			require.ElementsMatch(t, sharedIDs, ids)
			canonical, err := filtering.CanonicalizePhonePattern(tc.pattern)
			require.NoError(t, err)
			filter.Pattern = canonical
			require.NoError(t, app.UpdateFiltersChecked([]*management.Filter{filter}))
			if tc.matched {
				current, currentIDs := app.CurrentSelection(proof)
				require.True(t, current)
				require.ElementsMatch(t, sharedIDs, currentIDs)
			}
		})
	}
}

func TestInvalidPhoneReplacementPreservesPublishedMatcherAndProof(t *testing.T) {
	app, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	defer app.Close()
	app.detector = detector.NewWithLimits(100, 100)
	app.detector.RegisterSignature(voipsignatures.NewSIPSignature())
	filter := &management.Filter{Id: "phone", Type: management.FilterType_FILTER_PHONE_NUMBER, Pattern: "+49123456789", Enabled: true}
	require.NoError(t, app.UpdateFiltersChecked([]*management.Filter{filter, {Id: "phone-wildcard", Type: management.FilterType_FILTER_PHONE_NUMBER, Pattern: "+49*", Enabled: true}}))
	packet := mediaScopePacket(t, false, []byte("INVITE sip:+49123456789@carrier.test SIP/2.0\r\nFrom: <sip:+49123456789@carrier.test>;tag=1\r\nTo: <sip:+49123456789@carrier.test>\r\nCall-ID: retained-phone\r\n\r\n"))
	matched, _, proof := app.MatchPacketWithSelectionProof(packet)
	require.True(t, matched)
	for _, pattern := range []string{"12x34", "00", "011", "*00*", "12*34", "\\*123", "sip:alice123@domain.com", "000049123456789"} {
		filter.Pattern = pattern
		require.Error(t, app.UpdateFiltersChecked([]*management.Filter{filter}))
		current, ids := app.CurrentSelection(proof)
		require.True(t, current)
		require.ElementsMatch(t, []string{"phone", "phone-wildcard"}, ids)
		require.True(t, app.MatchPacket(packet))
		require.True(t, app.IsPolicyInitialized())
	}
}

func TestPhoneWildcardMatchesAcrossCPUAlgorithms(t *testing.T) {
	for _, algorithm := range []ahocorasick.Algorithm{ahocorasick.AlgorithmLinear, ahocorasick.AlgorithmAhoCorasick} {
		t.Run(string(algorithm), func(t *testing.T) {
			app, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			defer app.Close()
			app.acMatcher.SetAlgorithm(algorithm)
			app.detector = detector.NewWithLimits(100, 100)
			app.detector.RegisterSignature(voipsignatures.NewSIPSignature())
			require.NoError(t, app.UpdateFiltersChecked([]*management.Filter{{Id: "phone", Type: management.FilterType_FILTER_PHONE_NUMBER, Pattern: "*", Enabled: true}}))
			payload := []byte("INVITE sip:1234@carrier.test SIP/2.0\r\nFrom: <sip:1234@carrier.test>;tag=1\r\nTo: <sip:1234@carrier.test>\r\nCall-ID: phone-wildcard\r\n\r\n")
			packet := mediaScopePacket(t, false, payload)
			matched, ids := app.MatchPacketWithIDs(packet)
			require.True(t, matched)
			require.Equal(t, []string{"phone"}, ids)
			require.True(t, app.MatchPacket(packet))
			require.Equal(t, []bool{true}, app.MatchBatch([]gopacket.Packet{packet}))
			nonSIP := mediaScopePacket(t, true, []byte("GET / HTTP/1.1\r\nHost: unrelated.test\r\n\r\n"))
			require.False(t, app.MatchPacket(nonSIP))
			require.Equal(t, []bool{false}, app.MatchBatch([]gopacket.Packet{nonSIP}))
			alphabetic := matcherSnapshotSIPPacket(t, "alice")
			require.False(t, app.MatchPacket(alphabetic), "PHONE wildcard needs a nonempty observed number")
			require.Equal(t, []bool{false, false}, app.MatchBatch([]gopacket.Packet{alphabetic, alphabetic}))
			matched, ids, proof := app.MatchPacketWithSelectionProof(alphabetic)
			require.False(t, matched)
			require.Empty(t, ids)
			require.Empty(t, proof)
		})
	}
}

func TestPhoneObservedFormattingParityKeepsRawSIPUserSeparate(t *testing.T) {
	for _, backend := range []string{"cpu", "cpu-simd"} {
		for _, pattern := range []string{"+49*", "0049*", "01149*", "*456789", "*1234*", "49123456789", "*"} {
			t.Run(backend+"/"+pattern, func(t *testing.T) {
				app, err := NewApplicationFilter(&gpuaccel.GPUConfig{Enabled: backend != "cpu", Backend: backend, PatternAlgorithm: gpuaccel.PatternAlgorithmAhoCorasick, MaxBatchSize: 8})
				require.NoError(t, err)
				defer app.Close()
				if backend != "cpu" {
					require.True(t, app.enabled)
				}
				app.detector = detector.NewWithLimits(100, 100)
				app.detector.RegisterSignature(voipsignatures.NewSIPSignature())
				filters := []*management.Filter{{Id: "phone", Type: management.FilterType_FILTER_PHONE_NUMBER, Pattern: pattern, Enabled: true}, {Id: "raw", Type: management.FilterType_FILTER_SIP_USER, Pattern: "49*", Enabled: true}}
				require.NoError(t, app.UpdateFiltersChecked(filters))
				if backend != "cpu" && pattern != "49123456789" {
					require.True(t, app.gpuPhoneACBuilt, "exercise named normalized-phone automaton")
				}
				matcher, err := filtering.CompileSIPFilters(filters)
				require.NoError(t, err)
				for _, user := range []string{"+49-123.456789", "0049123456789", "01149123456789", "+49(123)456789"} {
					payload := []byte(fmt.Sprintf("INVITE sip:%s@carrier.test SIP/2.0\r\nFrom: <sip:%s@carrier.test>;tag=1\r\nTo: <sip:%s@carrier.test>\r\nCall-ID: phone-observed\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n", user, user, user))
					event, err := sip.Parse(payload, sip.ParseOptions{})
					require.NoError(t, err)
					ids, err := matcher.Match(event, "edge")
					require.NoError(t, err)
					require.Equal(t, []string{"phone"}, ids, user)
					packet := mediaScopePacket(t, false, payload)
					matched, hunterIDs, proof := app.MatchPacketWithSelectionProof(packet)
					require.True(t, matched, user)
					require.Equal(t, ids, hunterIDs)
					current, currentIDs := app.CurrentSelection(proof)
					require.True(t, current)
					require.Equal(t, ids, currentIDs)
					require.True(t, app.MatchPacket(packet), user)
					require.Equal(t, []bool{true, true}, app.MatchBatch([]gopacket.Packet{packet, packet}), user)
				}
				require.NoError(t, app.UpdateFiltersChecked(filters[1:]))
				packet := matcherSnapshotSIPPacket(t, "+49123456789")
				require.False(t, app.MatchPacket(packet), "normalized phone observations must not widen raw SIP_USER prefix")
				require.Equal(t, []bool{false, false}, app.MatchBatch([]gopacket.Packet{packet, packet}))
			})
		}
	}
}
