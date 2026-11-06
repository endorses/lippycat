//go:build hunter || tap || all

package hunter

import (
	"fmt"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/detector"
	voipsignatures "github.com/endorses/lippycat/internal/pkg/detector/signatures/voip"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestSIPURISchemeNormalizationMatchesSharedCompilerAndSIMD(t *testing.T) {
	for _, backend := range []string{"cpu", "cpu-simd"} {
		for _, scheme := range []string{"sip:", "SIP:", "SiP:", "sips:", "SIPS:", "SiPs:"} {
			for _, tc := range []struct {
				pattern, user string
				want          bool
			}{
				{"alice*", "ALICE", true}, {"Älice*", "ÄLICE", true}, {"Älice*", "älice", false}, {"Klice*", "Klice", false},
			} {
				t.Run(backend+"/"+scheme+"/"+tc.pattern+"/"+tc.user, func(t *testing.T) {
					app, err := NewApplicationFilter(&gpuaccel.GPUConfig{Enabled: backend != "cpu", Backend: backend, PatternAlgorithm: gpuaccel.PatternAlgorithmAhoCorasick, MaxBatchSize: 8})
					require.NoError(t, err)
					t.Cleanup(app.Close)
					app.detector = detector.NewWithLimits(100, 100)
					app.detector.RegisterSignature(voipsignatures.NewSIPSignature())
					rule := &management.Filter{Id: "uri", Type: management.FilterType_FILTER_SIP_URI, Pattern: tc.pattern, Enabled: true}
					require.NoError(t, app.UpdateFiltersChecked([]*management.Filter{rule}))
					if backend != "cpu" {
						require.True(t, app.enabled)
						require.True(t, app.gpuSIPURIACBuilt)
					}
					identity := scheme + tc.user + "@example.test"
					payload := []byte(fmt.Sprintf("INVITE %s SIP/2.0\r\nFrom: <%s>;tag=1\r\nTo: <%s>\r\nCall-ID: uri-scheme\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n", identity, identity, identity))
					event, err := sip.Parse(payload, sip.ParseOptions{})
					require.NoError(t, err)
					matcher, err := filtering.CompileSIPFilters([]*management.Filter{rule})
					require.NoError(t, err)
					expected := []string(nil)
					if tc.want {
						expected = []string{"uri"}
					}
					sharedIDs, err := matcher.Match(event, "edge")
					require.NoError(t, err)
					require.Equal(t, expected, sharedIDs)
					packet := mediaScopePacket(t, false, payload)
					matched, ids, proof := app.MatchPacketWithSelectionProof(packet)
					require.Equal(t, tc.want, matched)
					require.Equal(t, expected, ids)
					require.Equal(t, tc.want, len(proof) > 0)
					require.Equal(t, tc.want, app.MatchPacket(packet))
					require.Equal(t, []bool{tc.want, tc.want}, app.MatchBatch([]gopacket.Packet{packet, packet}))
				})
			}
		}
	}
}
