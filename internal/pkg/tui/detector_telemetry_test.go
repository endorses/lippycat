//go:build tui || all

package tui

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestTopologyConversionsDetachOptionalTelemetryDiagnostics(t *testing.T) {
	for _, path := range []string{"join", "processor join", "snapshot"} {
		for _, available := range []bool{false, true} {
			t.Run(path+map[bool]string{false: "/missing", true: "/reported"}[available], func(t *testing.T) {
				m := nodeChangeModel()
				hunter := &management.ConnectedHunter{HunterId: "edge", Stats: &management.HunterStats{}}
				if available {
					hunter.Stats.EventLossStatus = &management.EventLossStatus{Version: 1, CollectorEpoch: "collector", Producer: &management.EventLossProducerStatus{LocalPending: []*management.EventLossKindStatus{{Kind: management.EventLossObservationKind_EVENT_LOSS_OBSERVATION_KIND_CAPTURE, CountOnly: 7}}}}
					hunter.Stats.Detector = &management.DetectorTelemetry{FlowEntries: 7, SipIpPairPressureEpisodes: proto.Uint64(11)}
					hunter.Stats.ProcessorSelection = &management.ProcessorSelectionStatus{State: "retrying", Reason: "cooldown", Candidates: []string{"one"}}
					hunter.Stats.RawPackets = &management.RawPacketStatus{SpoolStateReported: proto.Bool(true), DurabilityUncertain: true, OldestAgeState: "restored_unknown", Delivery: &management.RawPacketDeliveryCounters{Epoch: "epoch", AcknowledgedPacketProducts: 13}}
				}
				owner := "root"
				wantRaw := proto.CloneOf(hunter.Stats.RawPackets)
				if available {
					hunter.Stats.RawPackets.Receiver = &management.RawPacketReceiverCounters{Version: 1, CounterEpoch: "foreign"}
				}
				switch path {
				case "join":
					message := nodeJoin("root-id", "edge")
					message.Update.GetHunterConnected().Hunter = hunter
					m, _ = m.handleTopologyUpdateMsg(message)
				case "processor join":
					owner = "child"
					m, _ = m.handleTopologyUpdateMsg(TopologyUpdateMsg{ProcessorAddr: "root", Update: &management.TopologyUpdate{ProcessorId: "root-id", UpdateType: management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED, Event: &management.TopologyUpdate_ProcessorConnected{ProcessorConnected: &management.ProcessorConnectedEvent{Processor: &management.ProcessorNode{Address: owner, ProcessorId: "child-id", Hunters: []*management.ConnectedHunter{hunter}}}}}})
				case "snapshot":
					m, _ = m.handleTopologyReceivedMsg(TopologyReceivedMsg{Address: "root", Topology: &management.ProcessorNode{Address: "root", ProcessorId: "root-id", Hunters: []*management.ConnectedHunter{hunter}}})
				}
				selection := m.connectionMgr.HuntersByProcessor[owner][0].ProcessorSelection
				loss := m.connectionMgr.HuntersByProcessor[owner][0].EventLossStatus
				require.True(t, proto.Equal(hunter.Stats.EventLossStatus, loss))
				raw := m.connectionMgr.HuntersByProcessor[owner][0].RawPackets
				require.True(t, proto.Equal(wantRaw, raw))
				require.True(t, proto.Equal(hunter.Stats.ProcessorSelection, selection))
				got := m.connectionMgr.HuntersByProcessor[owner][0].Detector
				require.True(t, proto.Equal(hunter.Stats.Detector, got))
				if available {
					require.NotSame(t, hunter.Stats.EventLossStatus, loss)
					hunter.Stats.EventLossStatus.Producer.LocalPending[0].CountOnly = 999
					require.EqualValues(t, 7, loss.Producer.LocalPending[0].CountOnly)
					require.NotSame(t, hunter.Stats.RawPackets, raw)
					*hunter.Stats.RawPackets.SpoolStateReported = false
					hunter.Stats.RawPackets.DurabilityUncertain = false
					require.True(t, *raw.SpoolStateReported)
					require.True(t, raw.DurabilityUncertain)
					hunter.Stats.RawPackets.Delivery.AcknowledgedPacketProducts = 999
					require.EqualValues(t, 13, raw.Delivery.AcknowledgedPacketProducts)
					require.NotSame(t, hunter.Stats.Detector, got)
					hunter.Stats.ProcessorSelection.State = "reused"
					hunter.Stats.ProcessorSelection.Candidates[0] = "reused"
					require.Equal(t, "retrying", selection.State)
					require.Equal(t, "one", selection.Candidates[0])
					hunter.Stats.Detector.FlowEntries = 99
					require.EqualValues(t, 7, got.FlowEntries)
				} else {
					require.Nil(t, loss)
					require.Nil(t, raw)
					require.Nil(t, got)
				}
			})
		}
	}
}
