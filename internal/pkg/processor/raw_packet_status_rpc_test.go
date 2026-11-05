//go:build processor || tap || all

package processor

import (
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRawPacketCustodyHeartbeatReachesStatusTopologyAndJSON(t *testing.T) {
	p, client, ctx := heartbeatRPCClient(t)
	registration, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	stream, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	defer func() { require.NoError(t, stream.CloseSend()) }()
	send := func(stats *management.HunterStats) {
		t.Helper()
		require.NoError(t, stream.Send(&management.HunterHeartbeat{HunterId: "edge", HeartbeatGeneration: registration.HeartbeatGeneration, Status: management.HunterStatus_STATUS_STOPPING, Stats: stats}))
		_, err := stream.Recv()
		require.NoError(t, err)
	}
	check := func(want *management.RawPacketStatus) {
		t.Helper()
		status, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
		require.NoError(t, err)
		topology, err := client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, status.Hunters, 1)
		require.Len(t, topology.Processor.Hunters, 1)
		for _, source := range []*management.ConnectedHunter{status.Hunters[0], topology.Processor.Hunters[0]} {
			require.True(t, proto.Equal(want, source.Stats.RawPackets))
			encoded, err := statusclient.HunterToJSON(source, false)
			require.NoError(t, err)
			var output struct {
				Stats map[string]json.RawMessage `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(encoded, &output))
			if want == nil {
				require.NotContains(t, output.Stats, "raw_packets")
			} else {
				require.Contains(t, output.Stats, "raw_packets")
				var raw management.RawPacketStatus
				require.NoError(t, json.Unmarshal(output.Stats["raw_packets"], &raw))
				require.True(t, proto.Equal(want, &raw))
				source.Stats.RawPackets.AckedSequence = 999
				if source.Stats.RawPackets.SpoolStateReported != nil {
					*source.Stats.RawPackets.SpoolStateReported = !*source.Stats.RawPackets.SpoolStateReported
				}
				source.Stats.RawPackets.OldestAgeState = "mutated"
				if source.Stats.RawPackets.Delivery != nil {
					source.Stats.RawPackets.Delivery.Epoch = "mutated"
					source.Stats.RawPackets.Delivery.AcknowledgedBatches = 999
				}
			}
		}
	}
	check(nil)
	// A legacy present status has neither modern source nor age availability.
	zero := &management.RawPacketStatus{}
	send(&management.HunterStats{RawPackets: zero})
	check(zero)
	for _, state := range []*management.RawPacketStatus{
		{SpoolStateReported: proto.Bool(false), OldestAgeState: "unavailable"},
		{SpoolStateReported: proto.Bool(true), OldestAgeState: "empty"},
		{SpoolStateReported: proto.Bool(true), OldestAgeState: "empty", Delivery: &management.RawPacketDeliveryCounters{Epoch: "current-process"}},
		{SpoolStateReported: proto.Bool(true), OldestAgeState: "empty", Delivery: &management.RawPacketDeliveryCounters{
			Epoch: "current-process", BatchSendAttempts: 7, PacketProductSendAttempts: 21,
			RepeatBatchSendAttempts: 2, RepeatPacketProductSendAttempts: 6, AcknowledgedBatches: 4, AcknowledgedPacketProducts: 12,
			ExactDuplicateBatchReceipts: 2, ExactDuplicateLossReceipts: 3, LossSendAttempts: 5, AcknowledgedLossReceipts: 4,
			Saturated: true, UnclassifiedBatchSendAttempts: 1, UnclassifiedPacketProductSendAttempts: 3,
		}},
		{SpoolStateReported: proto.Bool(true), OldestAgeState: "known", QueuedRecords: 3, QueuedBytes: 100, OldestAgeNs: 4, LastSequence: 8, PendingLossRanges: 2},
		{SpoolStateReported: proto.Bool(true), OldestAgeState: "restored_unknown", QueuedRecords: 1, LastSequence: 9, DurabilityUncertain: true, CleanupFault: true, Closed: true},
	} {
		send(&management.HunterStats{RawPackets: state})
		check(state)
	}
	settled := &management.RawPacketStatus{Profile: "reliable", AckScope: "central", DestinationId: "central", ProducerSessionId: "source-session", AckedSequence: 1, QueuedRecords: 0, QueuedBytes: 0, SpoolStateReported: proto.Bool(true), OldestAgeState: "empty", LastSequence: 1}
	send(&management.HunterStats{RawPackets: settled})
	settledSnapshot := proto.Clone(settled).(*management.RawPacketStatus)
	settled.AckedSequence = 77
	check(settledSnapshot)
	// Manager update and status snapshots each own their protobuf; RPC output
	// mutation cannot change a subsequent direct status snapshot either.
	direct, err := p.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
	require.NoError(t, err)
	direct.Hunters[0].Stats.RawPackets.QueuedRecords = 88
	check(settledSnapshot)
	send(nil)
	check(settledSnapshot)
	send(&management.HunterStats{})
	check(nil)
	send(&management.HunterStats{RawPackets: settledSnapshot})
	_, err = client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	check(nil)
}
