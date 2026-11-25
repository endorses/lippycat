//go:build all

package processor

import (
	"encoding/json"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"math"
	"path/filepath"
	"testing"
)

func TestBestEffortHandoffActualHeartbeatStatusTopologyAndJSON(t *testing.T) {
	_, client, ctx := heartbeatRPCClient(t)
	registration, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	require.True(t, registration.Accepted)
	stream, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, stream.CloseSend()) })
	collector := hunterstats.New()
	snapshots := []*management.HunterStats{collector.ToProto(0)}
	collector.EnableBestEffortHandoffCounters()
	snapshots = append(snapshots, collector.ToProto(0))
	collector.RecordBestEffortHandedOffPacketProducts(3)
	snapshots = append(snapshots, collector.ToProto(0))
	collector.RecordBestEffortHandedOffPacketProducts(math.MaxUint64)
	snapshots = append(snapshots, collector.ToProto(0), &management.HunterStats{CounterEpoch: "older-source"})
	for _, want := range snapshots {
		require.NoError(t, stream.Send(&management.HunterHeartbeat{HunterId: "edge", HeartbeatGeneration: registration.HeartbeatGeneration, Stats: want}))
		_, err = stream.Recv()
		require.NoError(t, err)
		status, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
		require.NoError(t, err)
		topology, err := client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		for _, h := range []*management.ConnectedHunter{status.Hunters[0], topology.Processor.Hunters[0]} {
			require.Equal(t, want.BestEffortHandedOffPacketProducts, h.Stats.BestEffortHandedOffPacketProducts)
			require.Equal(t, want.CounterEpoch, h.Stats.CounterEpoch)
			require.Equal(t, want.CountersSaturated, h.Stats.CountersSaturated)
			require.Equal(t, want.PacketsForwarded, h.Stats.PacketsForwarded)
			for _, pretty := range []bool{false, true} {
				body, err := statusclient.HunterToJSON(h, pretty)
				require.NoError(t, err)
				var got struct {
					Stats map[string]json.RawMessage `json:"stats"`
				}
				require.NoError(t, json.Unmarshal(body, &got))
				raw, present := got.Stats["best_effort_handed_off_packet_products"]
				require.Equal(t, want.BestEffortHandedOffPacketProducts != nil, present)
				if present {
					var n uint64
					require.NoError(t, json.Unmarshal(raw, &n))
					require.Equal(t, *want.BestEffortHandedOffPacketProducts, n)
				}
			}
			if h.Stats.BestEffortHandedOffPacketProducts != nil {
				*h.Stats.BestEffortHandedOffPacketProducts = 99
			}
		}
	}
	// A registration replacement cannot inherit old availability.
	replacement, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge"})
	require.NoError(t, err)
	require.True(t, replacement.Accepted)
	status, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
	require.NoError(t, err)
	require.Nil(t, status.Hunters[0].Stats.BestEffortHandedOffPacketProducts)
}

func TestNativeBestEffortHandoffUnavailable(t *testing.T) {
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{filepath.Join(t.TempDir(), "unopened.pcap")}})
	t.Cleanup(func() { require.Error(t, local.Start(t.Context())) })
	p := &Processor{packetSource: local, config: Config{ProcessorID: "native"}, sessionOutputManager: newSessionOutputManager(nil, nil)}
	require.Nil(t, p.SynthesizeVirtualHunter().Stats.BestEffortHandedOffPacketProducts)
	// Shared saturation is not availability.
	require.Nil(t, (&management.HunterStats{CountersSaturated: proto.Bool(true)}).BestEffortHandedOffPacketProducts)
}
