//go:build all

package hunt

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHuntVoIPFileReplayNegotiatedMediaAtProcessor(t *testing.T) {
	const hunterID = "negotiation-edge"
	const identity = "origin-rule"
	for _, setup := range []string{"reliable provisional offer", "delayed final offer"} {
		t.Run(setup, func(t *testing.T) {
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			expected := eventfixture.WriteNegotiatedVoIP(t, input, setup == "reliable provisional offer")
			cert, key := voipReplayCertificate(t, dir, hunterID)
			receiver := newVoIPReplayReceiver(t, dir, output, cert, key, &management.Filter{Id: identity, Type: management.FilterType_FILTER_SIP_USER, Pattern: "origin", Enabled: true}, &management.Filter{Id: "successor-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "successor", Enabled: true})
			batches := observeVoIPReplay(t, receiver)
			runVoIPFileReplay(t, hunterID, receiver.ListenAddr(), input, cert, key, 1)
			require.EqualValues(t, len(expected), receiver.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
			f, err := os.Open(output)
			require.NoError(t, err)
			defer func() { require.NoError(t, f.Close()) }()
			reader, err := pcapgo.NewReader(f)
			require.NoError(t, err)
			require.Equal(t, layers.LinkTypeEthernet, reader.LinkType())
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			for len(expected) > 0 {
				select {
				case batch := <-batches:
					for _, pkt := range batch.Packets {
						rec, ok := expected[string(pkt.Data)]
						require.True(t, ok, "unexpected or duplicated packet: %v", pkt.Metadata)
						delete(expected, string(pkt.Data))
						require.Equal(t, rec.CallID, pkt.Metadata.GetSip().GetCallId())
						require.Equal(t, []string{rec.RuleID}, pkt.MatchedFilterIds)
						if rec.Media {
							require.NotNil(t, pkt.Metadata.GetRtp())
							require.Empty(t, pkt.DirectMatchedFilterIds)
							require.Equal(t, []string{rec.RuleID}, pkt.InheritedMatchedFilterIds)
						} else {
							require.Equal(t, []string{rec.RuleID}, pkt.DirectMatchedFilterIds)
						}
						captured, err := packetwire.PacketOriginalCaptureTime(pkt)
						require.NoError(t, err)
						require.True(t, rec.Timestamp.Equal(captured))
						raw, ci, err := reader.ReadPacketData()
						require.NoError(t, err)
						require.Equal(t, pkt.Data, raw)
						require.Equal(t, len(raw), ci.CaptureLength)
						require.Equal(t, len(raw), ci.Length)
						require.True(t, captured.Equal(ci.Timestamp))
					}
				case <-ctx.Done():
					t.Fatalf("missing %d selected records at processor", len(expected))
				}
			}
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}
