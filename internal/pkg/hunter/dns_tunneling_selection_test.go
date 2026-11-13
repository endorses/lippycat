//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestDNSNativeCompletedMessagesPreserveConfiguredTunnelingAnalysis(t *testing.T) {
	for _, split := range []bool{false, true} {
		for _, enabled := range []bool{false, true} {
			t.Run(map[bool]string{false: "whole", true: "split"}[split]+map[bool]string{false: " disabled", true: " enabled"}[enabled], func(t *testing.T) {
				f := nativeDNSPath(t, dnsNativeRule("domain", "*.selected.test"))
				analyzer := NewDNSProcessorWithObservationClock(enabled, observationclock.NewReplay())
				t.Cleanup(analyzer.Stop)
				f.h.dnsProcessor = analyzer
				f.h.packetProducer.SetDNSMetadataProvider(analyzer)
				frame := nativeDNSFrame(t, "q83bc7v1zx294hj56nk0m4pt7res9w2ya.selected.test")
				chunks := [][]byte{frame}
				if split {
					cut := len(frame) / 2
					chunks = [][]byte{frame[:cut], frame[cut:]}
				}
				originals := nativeDNSOriginals(t, chunks...)
				f.feed(originals)
				seen := f.output(t, originals)
				require.Len(t, seen, len(chunks))
				require.EqualValues(t, len(chunks), f.h.statsCollector.GetMatched(), "matched products count original admissions, rather than logical messages")
				reports := analyzer.GetSuspiciousDomains(0, 10)
				if enabled {
					require.Len(t, reports, 1)
					require.EqualValues(t, 1, reports[0].QueryCount, "one completed message, never one observation per contributor")
				} else {
					require.Empty(t, reports)
				}
				for _, envelope := range seen {
					metadata := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, metadata))
					if split {
						require.Nil(t, metadata.Dns)
						continue
					}
					require.NotNil(t, metadata.Dns)
					if enabled {
						require.Positive(t, metadata.Dns.EntropyScore)
						require.Positive(t, metadata.Dns.TunnelingScore)
					} else {
						require.Zero(t, metadata.Dns.EntropyScore)
						require.Zero(t, metadata.Dns.TunnelingScore)
					}
				}
			})
		}
	}
}
