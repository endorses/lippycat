//go:build tui || all

package tui

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestPacketQueuesAllTopologyMappingsDetachAndClear(t *testing.T) {
	for _, path := range []string{"join", "processor join", "snapshot"} {
		t.Run(path, func(t *testing.T) {
			m := nodeChangeModel()
			owner := "root"
			if path == "processor join" {
				owner = "child"
			}
			apply := func(hunter *management.ConnectedHunter) {
				switch path {
				case "join":
					message := nodeJoin("root-id", "edge")
					message.Update.GetHunterConnected().Hunter = hunter
					m, _ = m.handleTopologyUpdateMsg(message)
				case "processor join":
					m, _ = m.handleTopologyUpdateMsg(TopologyUpdateMsg{ProcessorAddr: "root", Update: &management.TopologyUpdate{ProcessorId: "root-id", UpdateType: management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED, Event: &management.TopologyUpdate_ProcessorConnected{ProcessorConnected: &management.ProcessorConnectedEvent{Processor: &management.ProcessorNode{Address: owner, ProcessorId: "child-id", Hunters: []*management.ConnectedHunter{hunter}}}}}})
				case "snapshot":
					m, _ = m.handleTopologyReceivedMsg(TopologyReceivedMsg{Address: "root", Topology: &management.ProcessorNode{Address: "root", ProcessorId: "root-id", Hunters: []*management.ConnectedHunter{hunter}}})
				}
			}
			queues := &data.PacketQueueTelemetry{Version: 1, Capture: &data.CapturePacketQueues{OwnerEpoch: "capture", RegularCapacity: 7}, InputPayload: &data.CaptureInputPayloadReservation{OwnerEpoch: "input", ByteLimit: 99}, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "forward", ByteLimit: 100}, BatchQueue: &data.PacketBatchQueue{OwnerEpoch: "batch", Capacity: 3}}
			hunter := &management.ConnectedHunter{HunterId: "edge", Stats: &management.HunterStats{PacketQueues: queues}}
			apply(hunter)
			got := m.connectionMgr.HuntersByProcessor[owner][0].PacketQueues
			require.Equal(t, queues, got)
			queues.Capture.RegularCapacity = 70
			queues.InputPayload.ByteLimit = 990
			queues.ForwardingPayload.ByteLimit = 1000
			queues.BatchQueue.Capacity = 30
			require.EqualValues(t, 7, got.Capture.RegularCapacity)
			require.EqualValues(t, 99, got.InputPayload.ByteLimit)
			require.EqualValues(t, 100, got.ForwardingPayload.ByteLimit)
			require.EqualValues(t, 3, got.BatchQueue.Capacity)
			got.Capture.OwnerEpoch = "local mutation"
			require.Equal(t, "capture", queues.Capture.OwnerEpoch)
			hunter.Stats.PacketQueues = &data.PacketQueueTelemetry{Version: 99, Capture: &data.CapturePacketQueues{OwnerEpoch: "future"}}
			apply(hunter)
			require.EqualValues(t, 99, m.connectionMgr.HuntersByProcessor[owner][0].PacketQueues.Version)
			hunter.Stats.PacketQueues = nil
			apply(hunter)
			require.Nil(t, m.connectionMgr.HuntersByProcessor[owner][0].PacketQueues)
			hunter.Stats = nil
			apply(hunter)
			require.Nil(t, m.connectionMgr.HuntersByProcessor[owner][0].PacketQueues)
		})
	}
}
