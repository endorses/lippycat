//go:build all

package hunt

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestHuntVoIPFileReplayFragmentedTCPEventsCountSelectedOriginals(t *testing.T) {
	for _, family := range []struct {
		name                string
		ipv6                bool
		source, destination string
		ipHeader, fragExtra uint64
	}{
		{name: "IPv4", source: "192.0.2.1", destination: "192.0.2.2", ipHeader: 20},
		{name: "IPv6", ipv6: true, source: "2001:db8::1", destination: "2001:db8::2", ipHeader: 40, fragExtra: 32},
	} {
		t.Run(family.name, func(t *testing.T) {
			const hunterID = "voip-fragmented-tcp-events-edge"
			dir := t.TempDir()
			input := filepath.Join(dir, "interleaved-voip.pcap")
			originals, _, _ := writeFragmentedTCPReplayFixture(t, input, family.ipv6)
			var first, last time.Time
			for _, original := range originals {
				at := original.info.Timestamp
				if first.IsZero() || at.Before(first) {
					first = at
				}
				if at.After(last) {
					last = at
				}
			}
			invite := eventfixture.DialogMessage("selected", "fragmented-tcp-replay", "INVITE sip:peer@example.invalid SIP/2.0", "remote", "z9hG4bK-1", "1 INVITE", "", "")
			wantIPBytes := uint64(len(originals))*family.ipHeader + family.fragExtra + 3*20 + uint64(len(invite))

			cert, key := voipReplayCertificate(t, dir, hunterID)
			p, sink := newVoIPConnectionReceiver(t, dir, cert, key,
				&management.Filter{Id: "selected-user", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true})
			runVoIPFileReplay(t, hunterID, p.ListenAddr(), input, cert, key, 1,
				"--forward-mode=events", "--event-delivery-profile=memory_only", "--event-spool-dir="+t.TempDir())
			sink.join()
			stats := p.GetStats()
			require.Zero(t, stats.TotalPacketsReceived)
			require.Zero(t, stats.PacketWorkCounters.GetProcessedPacketProducts())
			require.Len(t, sink.connections, 1)

			conn := <-sink.connections
			env := conn.Envelope()
			require.True(t, events.HasValidDeliveryIdentity(env))
			require.Equal(t, hunterID, env.NodeID)
			require.Equal(t, input, env.Provenance.InputFile)
			require.Equal(t, events.CaptureScopeFiltered, env.CaptureScope)
			require.True(t, env.Partial)
			require.Equal(t, uint8(layers.IPProtocolTCP), env.Flow.Protocol)
			require.Equal(t, family.source, env.Flow.SourceAddress.String())
			require.Equal(t, family.destination, env.Flow.DestinationAddress.String())
			require.Equal(t, uint16(5060), env.Flow.SourcePort)
			require.Equal(t, uint16(5060), env.Flow.DestinationPort)
			require.Equal(t, first.UnixNano(), env.Timestamp.UnixNano())
			require.Equal(t, last.Sub(first), conn.Duration)
			require.EqualValues(t, len(originals), conn.OriginPackets)
			require.Equal(t, wantIPBytes, conn.OriginIPBytes)
			require.EqualValues(t, len(invite), conn.OriginBytes)
			require.Zero(t, conn.ResponsePackets)
			require.Zero(t, conn.ResponseIPBytes)
			require.Zero(t, conn.ResponseBytes)
		})
	}
}
