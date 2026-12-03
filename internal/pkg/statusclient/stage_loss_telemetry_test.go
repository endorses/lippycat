package statusclient

import (
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestHunterJSONPreservesSeparateStageLossesAndAvailability(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stats *management.HunterStats
	}{
		{"unavailable", nil}, {"reported zero", &management.HunterStats{}},
		{"independent counts", &management.HunterStats{CaptureLosses: 1, AnalysisLosses: 2, QueueLosses: 3, UnsupportedKindLosses: 4, TransportLosses: 5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := HunterToJSON(&management.ConnectedHunter{HunterId: "edge", Stats: tc.stats}, false)
			require.NoError(t, err)
			var got struct {
				Stats *map[string]json.RawMessage `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(wire, &got))
			if tc.stats == nil {
				require.Nil(t, got.Stats)
				return
			}
			require.NotNil(t, got.Stats)
			for key, want := range map[string]uint64{"capture_losses": tc.stats.CaptureLosses, "analysis_losses": tc.stats.AnalysisLosses, "queue_losses": tc.stats.QueueLosses, "unsupported_kind_losses": tc.stats.UnsupportedKindLosses, "transport_losses": tc.stats.TransportLosses} {
				raw, ok := (*got.Stats)[key]
				require.True(t, ok, key)
				var value uint64
				require.NoError(t, json.Unmarshal(raw, &value))
				require.Equal(t, want, value, key)
			}
			require.JSONEq(t, "0", string((*got.Stats)["packets_dropped"]), "stage counts must not be folded into packet loss")
		})
	}
}

func TestHunterJSONSourceStatsReportingTriState(t *testing.T) {
	for _, value := range []*bool{nil, new(bool), func() *bool { v := true; return &v }()} {
		wire, err := HunterToJSON(&management.ConnectedHunter{SourceStatsReported: value, Stats: &management.HunterStats{MediaRules: &management.MediaRuleStatus{}}}, false)
		require.NoError(t, err)
		var got map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(wire, &got))
		if value == nil {
			require.NotContains(t, got, "source_stats_reported")
		} else {
			var reported bool
			require.NoError(t, json.Unmarshal(got["source_stats_reported"], &reported))
			require.Equal(t, *value, reported)
		}
		require.NotEqual(t, "null", string(got["stats"]), "processor-owned fields survive unavailable source stats")
	}
}

func TestSourceStatsReportingOptionalWirePresence(t *testing.T) {
	for _, value := range []*bool{nil, new(bool), func() *bool { v := true; return &v }()} {
		original := &management.ConnectedHunter{SourceStatsReported: value}
		wire, err := proto.Marshal(original)
		require.NoError(t, err)
		var decoded management.ConnectedHunter
		require.NoError(t, proto.Unmarshal(wire, &decoded))
		if value == nil {
			require.Nil(t, decoded.SourceStatsReported)
		} else {
			require.NotNil(t, decoded.SourceStatsReported)
			require.Equal(t, *value, *decoded.SourceStatsReported)
		}
		field := decoded.ProtoReflect().Descriptor().Fields().ByName("source_stats_reported")
		require.EqualValues(t, 11, field.Number())
		require.True(t, field.HasPresence())
	}
}

func TestRetirementJSONKeepsUnknownDistinctFromReportedZero(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		wire, err := HunterToJSON(&management.ConnectedHunter{Stats: &management.HunterStats{RetirementDiscards: count, PacketsDropped: 10, BatchChannelDrops: 3}}, false)
		require.NoError(t, err)
		var got struct {
			Stats map[string]json.RawMessage `json:"stats"`
		}
		require.NoError(t, json.Unmarshal(wire, &got))
		if count == nil {
			require.NotContains(t, got.Stats, "retirement_discards")
		} else {
			var value uint64
			require.NoError(t, json.Unmarshal(got.Stats["retirement_discards"], &value))
			require.Equal(t, *count, value)
		}
		require.JSONEq(t, "10", string(got.Stats["packets_dropped"]))
		require.JSONEq(t, "3", string(got.Stats["batch_channel_drops"]))
	}
}

func TestDiscardCauseJSONPreservesOptionalCountsWithoutIncrementingLegacyTotals(t *testing.T) {
	for _, stats := range []*management.HunterStats{
		{}, {ShutdownDiscardedPacketProducts: proto.Uint64(0)},
		{ManagerRetirementDiscardedPacketProducts: proto.Uint64(7), ForwardingRepresentationRefusedPacketProducts: proto.Uint64(0)},
		{ForwardingRepresentationRefusedPacketProducts: proto.Uint64(9)},
		{BestEffortNoStreamPacketProducts: proto.Uint64(0), BestEffortEncodingErrorPacketProducts: proto.Uint64(11)},
		{BestEffortNoStreamPacketProducts: proto.Uint64(5)},
		{BestEffortEncodingErrorPacketProducts: proto.Uint64(0)},
		{PacketAnalysisLostOriginalRecords: proto.Uint64(6), DnsAnalysisLostOriginalRecords: proto.Uint64(6), BestEffortDiskCapacityRefusedPacketProducts: proto.Uint64(6), BestEffortDiskWriteFailedPacketProducts: proto.Uint64(11), BestEffortDiskReplayDiscardedPacketProducts: proto.Uint64(0), BestEffortDiskReplayDiscardedUnknownRecords: proto.Uint64(3)},
		{BestEffortDiskShutdownDiscardedUnknownRecords: proto.Uint64(0)},
		{BestEffortDiskShutdownDiscardedUnknownRecords: proto.Uint64(4), BestEffortDiskRetirementDiscardedUnknownRecords: proto.Uint64(0)},
		{BestEffortDiskRetirementDiscardedUnknownRecords: proto.Uint64(5)},
		{PacketAnalysisLostOriginalRecords: proto.Uint64(0), DnsAnalysisLostOriginalRecords: proto.Uint64(0), BestEffortDiskCapacityRefusedPacketProducts: proto.Uint64(0), BestEffortDiskWriteFailedPacketProducts: proto.Uint64(0), BestEffortDiskReplayDiscardedPacketProducts: proto.Uint64(11), ForwardingPayloadRefusedPacketProducts: proto.Uint64(0)},
		{ForwardingPayloadRefusedPacketProducts: proto.Uint64(15), ForwardingMetadataRefusedPacketProducts: proto.Uint64(0)},
		{ForwardingMetadataRefusedPacketProducts: proto.Uint64(6)},
		{ShutdownDiscardedPacketProducts: proto.Uint64(5), ManagerRetirementDiscardedPacketProducts: proto.Uint64(0)},
	} {
		wire, err := HunterToJSON(&management.ConnectedHunter{Stats: stats}, false)
		require.NoError(t, err)
		var got struct {
			Stats map[string]json.RawMessage `json:"stats"`
		}
		require.NoError(t, json.Unmarshal(wire, &got))
		for key, want := range map[string]*uint64{
			"forwarding_metadata_refused_packet_products":           stats.ForwardingMetadataRefusedPacketProducts,
			"forwarding_payload_refused_packet_products":            stats.ForwardingPayloadRefusedPacketProducts,
			"best_effort_disk_write_failed_packet_products":         stats.BestEffortDiskWriteFailedPacketProducts,
			"best_effort_disk_capacity_refused_packet_products":     stats.BestEffortDiskCapacityRefusedPacketProducts,
			"dns_analysis_lost_original_records":                    stats.DnsAnalysisLostOriginalRecords,
			"packet_analysis_lost_original_records":                 stats.PacketAnalysisLostOriginalRecords,
			"best_effort_disk_replay_discarded_packet_products":     stats.BestEffortDiskReplayDiscardedPacketProducts,
			"best_effort_disk_replay_discarded_unknown_records":     stats.BestEffortDiskReplayDiscardedUnknownRecords,
			"best_effort_disk_shutdown_discarded_unknown_records":   stats.BestEffortDiskShutdownDiscardedUnknownRecords,
			"best_effort_disk_retirement_discarded_unknown_records": stats.BestEffortDiskRetirementDiscardedUnknownRecords,
			"best_effort_no_stream_packet_products":                 stats.BestEffortNoStreamPacketProducts,
			"best_effort_encoding_error_packet_products":            stats.BestEffortEncodingErrorPacketProducts,
			"shutdown_discarded_packet_products":                    stats.ShutdownDiscardedPacketProducts,
			"manager_retirement_discarded_packet_products":          stats.ManagerRetirementDiscardedPacketProducts,
			"forwarding_representation_refused_packet_products":     stats.ForwardingRepresentationRefusedPacketProducts,
		} {
			raw, present := got.Stats[key]
			require.Equal(t, want != nil, present, key)
			if present {
				var count uint64
				require.NoError(t, json.Unmarshal(raw, &count))
				require.Equal(t, *want, count)
			}
		}
		require.NotContains(t, got.Stats, "retirement_discards")
		require.JSONEq(t, "0", string(got.Stats["packets_dropped"]))
	}
}

func TestBatchQueueRefusalJSONKeepsUnknownDistinctFromReportedZero(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		wire, err := HunterToJSON(&management.ConnectedHunter{Stats: &management.HunterStats{BatchQueueRefusedPacketProducts: count, PacketsDropped: 10, BatchChannelDrops: 10}}, false)
		require.NoError(t, err)
		var got struct {
			Stats map[string]json.RawMessage `json:"stats"`
		}
		require.NoError(t, json.Unmarshal(wire, &got))
		if count == nil {
			require.NotContains(t, got.Stats, "batch_queue_refused_packet_products")
		} else {
			var value uint64
			require.NoError(t, json.Unmarshal(got.Stats["batch_queue_refused_packet_products"], &value))
			require.Equal(t, *count, value)
		}
		require.JSONEq(t, "10", string(got.Stats["packets_dropped"]))
		require.JSONEq(t, "10", string(got.Stats["batch_channel_drops"]))
	}
}

func TestCaptureQueueRetirementJSONKeepsUnknownDistinctFromReportedZero(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		wire, err := HunterToJSON(&management.ConnectedHunter{Stats: &management.HunterStats{CaptureQueueRetiredPacketProducts: count, PacketsDropped: 10, BatchChannelDrops: 10}}, false)
		require.NoError(t, err)
		var got struct {
			Stats map[string]json.RawMessage `json:"stats"`
		}
		require.NoError(t, json.Unmarshal(wire, &got))
		if count == nil {
			require.NotContains(t, got.Stats, "capture_queue_retired_packet_products")
		} else {
			var value uint64
			require.NoError(t, json.Unmarshal(got.Stats["capture_queue_retired_packet_products"], &value))
			require.Equal(t, *count, value)
		}
		require.JSONEq(t, "10", string(got.Stats["packets_dropped"]))
		require.JSONEq(t, "10", string(got.Stats["batch_channel_drops"]))
	}
}
