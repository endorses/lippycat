package eventanalysis

import (
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

func TestDNSNoticeExpiredInputCannotRecreateEvidenceAfterUnrelatedProgress(t *testing.T) {
	for _, path := range []string{"captured_batch", "native", "envelope_batch"} {
		t.Run(path, func(t *testing.T) {
			r, dispatcher, sink := dnsReassemblyRuntime(t, []uint16{18053}, 0)
			r.cfg.Policy.DNS.Detector.MaxAge = 10 * time.Second
			r.cfg.ExpiryInterval = time.Hour
			require.NoError(t, r.Reset())
			base := time.Unix(1000, 0)
			query := func(source string, at time.Time) capture.PacketInfo {
				info, err := eventfixture.NetworkDatagram(source, "192.0.2.53", 42000, 18053,
					canonicalDNSPayload(t, 42, "abcdefghijklmnopqrstuvwxyz0123456789.example.test", false), at)
				require.NoError(t, err)
				return info
			}
			observePreusePackets(t, r, path, Source{NodeID: "edge", CaptureSource: "dns", CaptureEpoch: "one"},
				query("192.0.2.1", base), preuseUnrelatedPacket(t, base.Add(100*time.Second)),
				query("192.0.2.2", base.Add(time.Second)), query("192.0.2.3", base.Add(101*time.Second)))
			observations, notices := dnsReassemblyOutput(t, dispatcher, sink)
			require.Len(t, observations, 3, "stale evidence refusal does not suppress physical DNS observations")
			require.True(t, base.Add(time.Second).Equal(observations[1].Envelope().Timestamp))
			require.Len(t, notices, 2, "the expired query cannot resurrect notice evidence")
			require.True(t, base.Equal(notices[0].Envelope().Timestamp))
			require.True(t, base.Add(101*time.Second).Equal(notices[1].Envelope().Timestamp))
			require.EqualValues(t, 1, notices[1].DNS.Queries)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.3")}, notices[1].DNS.SourceIPs)
			require.Equal(t, 1, r.dnsTunneling.Stats().Domains)
		})
	}
}
