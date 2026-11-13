//go:build hunter || tap || all

package hunter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestNativeFileSelectorCannotInheritSiblingTLSClassification(t *testing.T) {
	for _, changed := range []string{"same file", "path", "argument", "section", "interface", "file then live", "live then file", "live"} {
		t.Run(changed, func(t *testing.T) {
			af, err := NewApplicationFilterWithObservationClock(nil, detector.DefaultLimits(), observationclock.NewReplay())
			require.NoError(t, err)
			t.Cleanup(af.Close)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "alice", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}}))
			first := selectorTLSPacket(t, selectorClientHello(nil))
			second := selectorTLSPacket(t, []byte("INVITE sip:alice@example.test SIP/2.0\r\nVia: SIP/2.0/TCP a\r\nFrom: <sip:alice@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: original\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"))
			first.Metadata().Timestamp = time.Unix(100, 0)
			second.Metadata().Timestamp = time.Unix(101, 0)
			facts := observationscope.Facts{InputFile: "file.pcapng", CaptureEpoch: "pass", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true}
			a, err := observationscope.New(facts)
			require.NoError(t, err)
			switch changed {
			case "path":
				facts.InputFile = "other.pcapng"
			case "argument":
				facts.FileArgumentIndex++
			case "section":
				facts.FileSectionID++
			case "interface":
				facts.FileInterfaceID++
			}
			b, err := observationscope.New(facts)
			require.NoError(t, err)
			if changed != "live" && changed != "live then file" {
				capture.StampObservationScope(first, a)
			}
			if changed != "live" && changed != "file then live" {
				capture.StampObservationScope(second, b)
			}
			require.False(t, af.MatchPacket(first), "TLS must not match a SIP user selector")
			require.Positive(t, af.detector.Telemetry().CacheEntries, "real selector path primes TLS session cache")
			matched, ids, proof := af.MatchPacketWithSelectionProof(second)
			if changed == "same file" || changed == "live" {
				require.False(t, matched, "existing within-file/live session caching is preserved")
			} else {
				require.True(t, matched, "another file's TLS cache cannot suppress valid SIP selection")
				require.Equal(t, []string{"alice"}, ids)
			}
			require.Equal(t, time.Unix(101, 0), af.detector.ObservationClock().Now())
			require.Equal(t, []bool{false, matched}, af.MatchBatch([]gopacket.Packet{first, second}), "batch selectors use the same private detector lookup")
			if matched {
				require.NoError(t, af.ResetCaptureAnalysis())
				current, currentIDs := af.CurrentSelection(proof)
				require.True(t, current, "reset does not mint or withdraw policy lifetimes")
				require.Equal(t, ids, currentIDs)
				require.Zero(t, af.detector.Telemetry().CacheEntries)
				require.Zero(t, af.detector.Telemetry().SIPIPPairEntries)
				require.True(t, af.MatchPacket(second), "new pass starts with fresh scoped analysis")
			}

		})
	}
}
