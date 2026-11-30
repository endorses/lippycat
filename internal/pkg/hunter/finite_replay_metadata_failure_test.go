//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestFiniteReplayNativeMetadataRefusalFollowsSelection(t *testing.T) {
	for _, native := range []string{"observed", "retained"} {
		t.Run(native, func(t *testing.T) {
			pool := payloadbudget.New(1)
			batches := make(chan *pipeline.PacketBatch, 1)
			queue := forwarding.NewFiniteReplayQueue(batches)
			collector := stats.New()
			manager, err := forwarding.NewChecked(forwarding.Config{BatchSize: 1, ForwardingPayloadPool: pool, FiniteReplayQueue: queue}, collector, nil, t.Context(), batches)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, manager.Close()) })
			h := &Hunter{packetProducer: manager, forwardingPayloadPool: pool}
			info := mailForwardingPacket(t)
			info.SourcePath = "replay.pcap"
			metadata := &data.PacketMetadata{Protocol: "SMTP", Info: "matched mail"}
			var released int
			forward := func(allowed bool) error {
				if native == "retained" {
					return h.forwardRetainedPacket(info, metadata, func(*pipeline.PacketEnvelope) bool { return allowed }, func() { released++ })
				}
				return h.ForwardPacketInfoWithSelectionChecks(info, metadata, nil, nil, nil, nil, func() bool { return allowed }, nil)
			}
			require.ErrorIs(t, forward(false), forwarding.ErrCaptureProvenance)
			require.False(t, queue.Incomplete(), "revoked selection has no admitted output to lose")
			before := collector.ToProto(0)
			require.NotNil(t, before.ForwardingMetadataRefusedPacketProducts)
			require.Zero(t, before.GetForwardingMetadataRefusedPacketProducts())
			require.ErrorIs(t, forward(true), payloadbudget.ErrTooLarge)
			require.True(t, queue.Incomplete())
			after := collector.ToProto(0)
			require.EqualValues(t, 1, after.GetForwardingMetadataRefusedPacketProducts())
			require.Equal(t, before.BatchChannelDrops, after.BatchChannelDrops, "native publishers retain original loss ownership")
			require.NotNil(t, collector.ToProto(0).ForwardingPayloadRefusedPacketProducts)
			require.Zero(t, collector.ToProto(0).GetForwardingPayloadRefusedPacketProducts(), "separate metadata preparation failed before collector staging")
			require.Empty(t, batches)
			require.Zero(t, pool.Snapshot().Bytes)
			if native == "retained" {
				require.Equal(t, 2, released, "each native selection lease releases once")
			}
		})
	}
}
