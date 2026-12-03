//go:build all

package processor

import (
	"encoding/json"
	"math"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestQueuedBoundaryRefusalProducerHeartbeatActualStatusTopologyAndJSON(t *testing.T) {
	p, client, ctx := heartbeatRPCClient(t)
	registration, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	require.True(t, registration.Accepted)
	stream, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, stream.CloseSend()) })
	check := func(want *management.HunterStats) {
		t.Helper()
		response, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
		require.NoError(t, err)
		topology, err := client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, response.Hunters, 1)
		require.Len(t, topology.Processor.Hunters, 1)
		for _, h := range []*management.ConnectedHunter{response.Hunters[0], topology.Processor.Hunters[0]} {
			require.Equal(t, want.PrequeueBoundaryRefusedPacketProducts, h.Stats.PrequeueBoundaryRefusedPacketProducts)
			require.Equal(t, want.QueuedBoundaryRefusedPacketProducts, h.Stats.QueuedBoundaryRefusedPacketProducts)
			require.Equal(t, want.NativeAnalysisLostOriginalRecords, h.Stats.NativeAnalysisLostOriginalRecords)
			require.Equal(t, want.NativeSipMetadataRetentionRefusedPacketProducts, h.Stats.NativeSipMetadataRetentionRefusedPacketProducts)
			require.Equal(t, want.ApplicationFilterRejectedPacketProducts, h.Stats.ApplicationFilterRejectedPacketProducts)
			require.Equal(t, want.SelectionRevalidationRejectedPacketProducts, h.Stats.SelectionRevalidationRejectedPacketProducts)
			require.Equal(t, want.ObservedCaptureBoundaryRefusedAttempts, h.Stats.ObservedCaptureBoundaryRefusedAttempts)
			require.Equal(t, want.CounterEpoch, h.Stats.CounterEpoch)
			require.Equal(t, want.CountersSaturated, h.Stats.CountersSaturated)
			require.Equal(t, want.PacketsDropped, h.Stats.PacketsDropped)
			require.Equal(t, want.BatchChannelDrops, h.Stats.BatchChannelDrops)
			body, err := statusclient.HunterToJSON(h, false)
			require.NoError(t, err)
			var decoded struct {
				Stats map[string]json.RawMessage `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(body, &decoded))
			for key, count := range map[string]*uint64{
				"application_filter_rejected_packet_products":           want.ApplicationFilterRejectedPacketProducts,
				"native_sip_metadata_retention_refused_packet_products": want.NativeSipMetadataRetentionRefusedPacketProducts,
				"prequeue_boundary_refused_packet_products":             want.PrequeueBoundaryRefusedPacketProducts,
				"queued_boundary_refused_packet_products":               want.QueuedBoundaryRefusedPacketProducts,
				"selection_revalidation_rejected_packet_products":       want.SelectionRevalidationRejectedPacketProducts,
			} {
				if count == nil {
					require.NotContains(t, decoded.Stats, key)
				} else {
					var got uint64
					require.NoError(t, json.Unmarshal(decoded.Stats[key], &got))
					require.Equal(t, *count, got)
				}
			}
			if h.Stats.QueuedBoundaryRefusedPacketProducts != nil {
				*h.Stats.QueuedBoundaryRefusedPacketProducts = 99
				*h.Stats.SelectionRevalidationRejectedPacketProducts = 98
			}
			if h.Stats.PrequeueBoundaryRefusedPacketProducts != nil {
				*h.Stats.PrequeueBoundaryRefusedPacketProducts = 97
			}
			if h.Stats.NativeAnalysisLostOriginalRecords != nil {
				*h.Stats.NativeAnalysisLostOriginalRecords = 96
			}
			if h.Stats.ApplicationFilterRejectedPacketProducts != nil {
				*h.Stats.ApplicationFilterRejectedPacketProducts = 94
			}
			if h.Stats.NativeSipMetadataRetentionRefusedPacketProducts != nil {
				*h.Stats.NativeSipMetadataRetentionRefusedPacketProducts = 95
			}
		}
		stored := p.hunterManager.GetAll("")[0]
		require.Equal(t, want.PrequeueBoundaryRefusedPacketProducts, stored.PrequeueBoundaryRefusedPacketProducts)
		require.Equal(t, want.QueuedBoundaryRefusedPacketProducts, stored.QueuedBoundaryRefusedPacketProducts, "RPC result mutation cannot change the source observation")
		require.Equal(t, want.NativeAnalysisLostOriginalRecords, stored.NativeAnalysisLostOriginalRecords)
		require.Equal(t, want.NativeSipMetadataRetentionRefusedPacketProducts, stored.NativeSIPMetadataRetentionRefusedPacketProducts)
		require.Equal(t, want.ApplicationFilterRejectedPacketProducts, stored.ApplicationFilterRejectedPacketProducts)
		require.Equal(t, want.SelectionRevalidationRejectedPacketProducts, stored.SelectionRevalidationRejectedPacketProducts)
	}
	send := func(stats *management.HunterStats) {
		t.Helper()
		require.NoError(t, stream.Send(&management.HunterHeartbeat{HunterId: "edge", HeartbeatGeneration: registration.HeartbeatGeneration, Status: management.HunterStatus_STATUS_STOPPING, Stats: stats}))
		_, err := stream.Recv()
		require.NoError(t, err)
		check(stats)
	}
	collector := hunterstats.New()
	send(collector.ToProto(0))
	collector.EnablePrequeueBoundaryCounters()
	collector.RecordApplicationFilterVerdict(false)
	measured := collector.ToProto(0)
	require.Equal(t, proto.Uint64(0), measured.ApplicationFilterRejectedPacketProducts)
	require.Equal(t, proto.Uint64(0), measured.PrequeueBoundaryRefusedPacketProducts)
	measured.NativeAnalysisLostOriginalRecords = proto.Uint64(0)
	measured.NativeSipMetadataRetentionRefusedPacketProducts = proto.Uint64(0)
	send(measured)
	collector.RecordQueuedBoundaryRefusedPacketProducts(2)
	collector.RecordSelectionRevalidationRejectedPacketProducts(3)
	collector.RecordObservedCaptureBoundaryRefusedAttempts(4)
	collector.RecordPrequeueBoundaryRefusedPacketProducts(5)
	collector.RecordApplicationFilterVerdict(true)
	actual := collector.ToProto(0)
	require.Equal(t, proto.Uint64(1), actual.ApplicationFilterRejectedPacketProducts)
	require.EqualValues(t, 2, actual.GetQueuedBoundaryRefusedPacketProducts())
	require.EqualValues(t, 3, actual.GetSelectionRevalidationRejectedPacketProducts())
	require.EqualValues(t, 4, actual.GetObservedCaptureBoundaryRefusedAttempts())
	require.EqualValues(t, 5, actual.GetPrequeueBoundaryRefusedPacketProducts())
	require.EqualValues(t, 14, actual.PacketsDropped, "classified subsets must not be added a second time")
	actual.NativeAnalysisLostOriginalRecords = proto.Uint64(6)
	actual.NativeSipMetadataRetentionRefusedPacketProducts = proto.Uint64(7)
	send(actual)
	send(actual)
	// Typed boundary publication is separate from the producer's actual recording
	// regressions; neither this snapshot nor its repetition increments a source.
	maximum := proto.Clone(actual).(*management.HunterStats)
	maximum.ApplicationFilterRejectedPacketProducts = proto.Uint64(math.MaxUint64)
	maximum.QueuedBoundaryRefusedPacketProducts = proto.Uint64(math.MaxUint64)
	maximum.PrequeueBoundaryRefusedPacketProducts = proto.Uint64(math.MaxUint64)
	maximum.NativeAnalysisLostOriginalRecords = proto.Uint64(math.MaxUint64)
	maximum.NativeSipMetadataRetentionRefusedPacketProducts = proto.Uint64(math.MaxUint64)
	maximum.PacketsDropped, maximum.BatchChannelDrops = math.MaxUint64, math.MaxUint64
	maximum.CountersSaturated = proto.Bool(true)
	send(maximum)
	send(&management.HunterStats{CounterEpoch: "older-source"})
	replacement := hunterstats.New().ToProto(0)
	require.NotEqual(t, actual.CounterEpoch, replacement.CounterEpoch)
	send(replacement)
}

func TestNativeVirtualHunterQueuedBoundaryRefusalMeasuredZeroWithSharedSourceOverflow(t *testing.T) {
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{filepath.Join(t.TempDir(), "unopened.pcap")}})
	t.Cleanup(func() { require.Error(t, local.Start(t.Context())) })
	p := &Processor{packetSource: local, config: Config{ProcessorID: "native"}, sessionOutputManager: newSessionOutputManager(nil, nil)}
	first := p.SynthesizeVirtualHunter().Stats
	require.Nil(t, first.NativeSipMetadataRetentionRefusedPacketProducts)
	require.NoError(t, local.SetSIPRetention(sipretention.New(4096, 4096)))
	require.Nil(t, first.PrequeueBoundaryRefusedPacketProducts)
	require.NotEmpty(t, first.CounterEpoch)
	require.NotNil(t, first.CountersSaturated)
	require.Nil(t, first.ObservedCaptureBoundaryRefusedAttempts, "native queued products do not imply observed callback attempts")
	require.Nil(t, first.SendErrorPacketProducts, "native handoff does not imply an RPC Send attempt")
	require.NotNil(t, first.QueuedBoundaryRefusedPacketProducts)
	require.Zero(t, first.GetQueuedBoundaryRefusedPacketProducts(), "native owner measures this population")
	p.finalEventStats = eventanalysis.Stats{OwnedCountersSaturated: true}
	second := p.SynthesizeVirtualHunter().Stats
	require.Equal(t, proto.Uint64(0), second.NativeSipMetadataRetentionRefusedPacketProducts)
	require.Equal(t, first.CounterEpoch, second.CounterEpoch)
	require.True(t, second.GetCountersSaturated())
	require.NotNil(t, second.QueuedBoundaryRefusedPacketProducts)
	require.Zero(t, second.GetQueuedBoundaryRefusedPacketProducts(), "independent overflow cannot invent refused products")
}
