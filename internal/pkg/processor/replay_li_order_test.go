//go:build (processor || tap || all) && li

package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestReplayLIRecordsReachDispatchBeforeFutureCaptureTime(t *testing.T) {
	for _, withoutAggregator := range []bool{false, true} {
		t.Run(map[bool]string{false: "calls", true: "callless_without_aggregator"}[withoutAggregator], func(t *testing.T) {
			p, filter := newFinalizationReproductionProcessor(t, true)
			p.callAggregator.SetRetryWindow(time.Minute)
			local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused"}, OfflinePasses: sourceRepeatCountForLI(2)})
			p.SetPacketSource(local)
			at := time.Unix(100, 0)
			scope := "replay/li-order"
			key := scopedCallKey(scope, "call")
			packets := []*data.CapturedPacket{clockCallPacket("call", "INVITE", "INVITE", 0, at), clockCallPacket("call", "RESPONSE", "INVITE", 503, at.Add(time.Second)), {TimestampNs: at.Add(2 * time.Minute).UnixNano(), Metadata: &data.PacketMetadata{Transport: "udp"}}}
			if withoutAggregator {
				p.callAggregator = nil
				packets[0].Metadata.Sip = nil
				packets[0].Metadata.Rtp = &data.RTPMetadata{Ssrc: 1}
				packets = packets[:1]
			}
			for _, packet := range packets[:len(packets)-1] {
				packet.Data = []byte{1, 2, 3, 4}
				packet.LinkType = uint32(layers.LinkTypeEthernet)
				packet.CaptureLength = 4
				packet.OriginalLength = 4
				packet.MatchedFilterIds = []string{filter}
			}
			if withoutAggregator {
				packets[0].MatchedFilterIds = []string{filter}
			}
			var observed []time.Time
			p.afterLIPacket = func() {
				if p.callAggregator != nil {
					observed = append(observed, p.callAggregator.DecisionTime(key))
				} else {
					observed = append(observed, at)
				}
			}
			batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: local.SourceID(), CaptureEpoch: "li-order", Packets: packets})
			require.NoError(t, err)
			batch.HistoricalReplay = true
			batch.ReplayPass = 2
			for i, packet := range packets {
				batch.Envelopes[i].Source.ObservationTime = time.Unix(0, packet.TimestampNs)
				batch.Envelopes[i].Source.ObservationTimeKnown = true
			}
			p.processBatch(batch)
			if withoutAggregator {
				require.Equal(t, []time.Time{at}, observed)
			} else {
				require.Equal(t, []time.Time{at, at.Add(time.Second)}, observed)
				require.True(t, p.callLifecycle.IsFinalized(key))
			}
		})
	}
}
func sourceRepeatCountForLI(n uint32) *uint32 { return &n }
