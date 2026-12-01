//go:build processor || tap || all

package processor

import (
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/batchreport"
	"github.com/endorses/lippycat/internal/pkg/processor/downstream"
	"github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"github.com/endorses/lippycat/internal/pkg/processor/stats"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRawDestinationRefusalStatusAndReceivedBatchStayIndependent(t *testing.T) {
	p := &Processor{
		config:            Config{ProcessorID: "receiver"},
		hunterManager:     hunter.NewManager("receiver", 1, nil),
		downstreamManager: downstream.NewManager(false, "", "", "", false, ""),
	}
	p.statsCollector = stats.NewCollector("receiver", &p.packetsReceived, &p.packetsForwarded)
	t.Cleanup(func() { p.downstreamManager.Shutdown(time.Second) })
	m := p.hunterManager
	const sourceID = "edge"
	_, _, err := m.Register(sourceID, "host", nil, nil)
	require.NoError(t, err)
	contract, ok := m.AdmitPacketStream(sourceID)
	require.True(t, ok)
	now := time.Now()
	carried := &data.BatchStats{
		RawDestinationRefusedPacketProducts:          proto.Uint64(4),
		CaptureQueueDestinationRefusedPacketProducts: proto.Uint64(13),
		CaptureQueueShutdownRefusedPacketProducts:    proto.Uint64(14),
		SelectedPacketProducts:                       proto.Uint64(7),
		CountersSaturated:                            proto.Bool(false),
		CounterEpoch:                                 "carried",
		Dropped:                                      11,
	}
	report := batchreport.New(&data.PacketBatch{HunterId: sourceID, Sequence: 1, Stats: carried},
		management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT, sourceID, now,
		management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, proto.Bool(false))
	require.NoError(t, m.RecordPacketBatchReport(t.Context(), sourceID, contract, report, now))
	*carried.RawDestinationRefusedPacketProducts = 88
	*report.Stats.RawDestinationRefusedPacketProducts = 89
	*carried.SelectedPacketProducts = 87
	*report.Stats.SelectedPacketProducts = 88
	*carried.CaptureQueueDestinationRefusedPacketProducts = 91
	*report.Stats.CaptureQueueShutdownRefusedPacketProducts = 92

	check := func(want *uint64, wantReport bool) {
		t.Helper()
		status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: sourceID})
		require.NoError(t, err)
		topology, err := p.GetTopology(t.Context(), &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, status.Hunters, 1)
		require.Len(t, topology.Processor.Hunters, 1)
		statusJSON, err := statusclient.StatusResponseToJSON(status, false)
		require.NoError(t, err)
		topologyJSON, err := statusclient.TopologyToJSON(topology, false)
		require.NoError(t, err)
		for _, body := range [][]byte{statusJSON, topologyJSON} {
			var decoded struct {
				Reports *management.PacketBatchReportSet `json:"packet_batch_reports"`
			}
			require.NoError(t, json.Unmarshal(body, &decoded))
			if wantReport {
				require.Len(t, decoded.Reports.GetReports(), 1)
				require.Equal(t, proto.Uint64(4), decoded.Reports.Reports[0].Stats.RawDestinationRefusedPacketProducts)
				require.Equal(t, proto.Uint64(13), decoded.Reports.Reports[0].Stats.CaptureQueueDestinationRefusedPacketProducts)
				require.Equal(t, proto.Uint64(14), decoded.Reports.Reports[0].Stats.CaptureQueueShutdownRefusedPacketProducts)
				require.Equal(t, proto.Uint64(7), decoded.Reports.Reports[0].Stats.SelectedPacketProducts)
			} else {
				require.Empty(t, decoded.Reports.GetReports())
			}
		}
		for _, h := range []*management.ConnectedHunter{status.Hunters[0], topology.Processor.Hunters[0]} {
			require.Equal(t, want, h.Stats.RawDestinationRefusedPacketProducts)
			require.Equal(t, want, h.Stats.SelectedPacketProducts)
			require.Equal(t, want, h.Stats.CaptureQueueDestinationRefusedPacketProducts)
			require.Equal(t, want, h.Stats.CaptureQueueShutdownRefusedPacketProducts)
			require.Zero(t, h.Stats.PacketsDropped)
			require.Zero(t, h.Stats.BatchChannelDrops)
			body, err := statusclient.HunterToJSON(h, false)
			require.NoError(t, err)
			var decoded struct {
				Stats map[string]json.RawMessage `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(body, &decoded))
			raw, present := decoded.Stats["raw_destination_refused_packet_products"]
			selected, selectedPresent := decoded.Stats["selected_packet_products"]
			require.Equal(t, want != nil, selectedPresent)
			require.Equal(t, raw, selected)
			for _, name := range []string{"capture_queue_destination_refused_packet_products", "capture_queue_shutdown_refused_packet_products"} {
				value, exists := decoded.Stats[name]
				require.Equal(t, present, exists)
				require.Equal(t, raw, value)
			}
			require.Equal(t, want != nil, present)
			if present {
				var count uint64
				require.NoError(t, json.Unmarshal(raw, &count))
				require.Equal(t, *want, count)
			}
			if h.Stats.RawDestinationRefusedPacketProducts != nil {
				*h.Stats.RawDestinationRefusedPacketProducts = 90
				*h.Stats.SelectedPacketProducts = 88
				*h.Stats.CaptureQueueDestinationRefusedPacketProducts = 98
				*h.Stats.CaptureQueueShutdownRefusedPacketProducts = 99
			}
		}
		if wantReport {
			require.True(t, proto.Equal(status.ProcessorStats.PacketBatchReports, topology.Processor.PacketBatchReports))
			batchStats := status.ProcessorStats.PacketBatchReports.Reports[0].Stats
			require.Equal(t, "carried", batchStats.CounterEpoch)
			require.EqualValues(t, 11, batchStats.Dropped)
			*batchStats.RawDestinationRefusedPacketProducts = 91
			*batchStats.SelectedPacketProducts = 89
		}
	}
	check(nil, true)
	for _, count := range []uint64{0, 9, math.MaxUint64} {
		stats := &management.HunterStats{RawDestinationRefusedPacketProducts: proto.Uint64(count),
			SelectedPacketProducts:                       proto.Uint64(count),
			CaptureQueueDestinationRefusedPacketProducts: proto.Uint64(count),
			CaptureQueueShutdownRefusedPacketProducts:    proto.Uint64(count),
			CounterEpoch: "heartbeat", CountersSaturated: proto.Bool(count == math.MaxUint64)}
		m.UpdateHeartbeat(sourceID, 1, management.HunterStatus_STATUS_HEALTHY, stats)
		*stats.RawDestinationRefusedPacketProducts = 92
		*stats.SelectedPacketProducts = 93
		*stats.CaptureQueueDestinationRefusedPacketProducts = 94
		*stats.CaptureQueueShutdownRefusedPacketProducts = 95
		check(&count, true)
		*m.GetAll(sourceID)[0].RawDestinationRefusedPacketProducts = 93
		m.UpdateHeartbeat(sourceID, 2, management.HunterStatus_STATUS_HEALTHY, nil)
		check(&count, true)
	}
	m.UpdateHeartbeat(sourceID, 3, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	check(nil, true)
	_, _, err = m.Register(sourceID, "replacement", nil, nil)
	require.NoError(t, err)
	check(nil, false)
	require.ErrorIs(t, m.RecordPacketBatchReport(t.Context(), sourceID, contract, report, now), hunter.ErrPacketStreamRegistration)
}
