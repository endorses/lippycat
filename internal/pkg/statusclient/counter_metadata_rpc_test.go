//go:build processor || tap || all

package statusclient_test

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

func TestCounterMetadataHeartbeatStatusTopologyAndCLIJSON(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0700))
	p, err := processor.New(processor.Config{ListenAddr: "127.0.0.1:0", ProcessorID: "counter-status", FilterFile: filepath.Join(directory, "filters.yaml")})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, p.Shutdown()) })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	management.RegisterManagementServiceServer(server, p)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-served) })
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client := management.NewManagementServiceClient(conn)
	register := func() {
		t.Helper()
		registration, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", Hostname: "host"})
		require.NoError(t, err)
		require.True(t, registration.Accepted)
	}
	register()
	heartbeat, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	stamp := int64(0)
	send := func(stats *management.HunterStats) {
		t.Helper()
		stamp++
		require.NoError(t, heartbeat.Send(&management.HunterHeartbeat{HunterId: "edge", TimestampNs: stamp, Stats: stats}))
		_, err := heartbeat.Recv()
		require.NoError(t, err)
	}
	check := func(epoch string, saturated *bool) {
		t.Helper()
		status, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
		require.NoError(t, err)
		topology, err := client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, status.Hunters, 1)
		require.Len(t, topology.Processor.Hunters, 1)
		for _, hunter := range []*management.ConnectedHunter{status.Hunters[0], topology.Processor.Hunters[0]} {
			require.Equal(t, epoch, hunter.Stats.CounterEpoch)
			require.Equal(t, saturated, hunter.Stats.CountersSaturated)
			encoded, err := statusclient.HunterToJSON(hunter, false)
			require.NoError(t, err)
			var output struct {
				Stats map[string]json.RawMessage `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(encoded, &output))
			_, hasEpoch := output.Stats["counter_epoch"]
			require.Equal(t, epoch != "", hasEpoch)
			value, hasSaturation := output.Stats["counters_saturated"]
			require.Equal(t, saturated != nil, hasSaturation)
			if saturated != nil {
				var got bool
				require.NoError(t, json.Unmarshal(value, &got))
				require.Equal(t, *saturated, got, "explicit false must survive JSON omitempty")
			}
		}
	}
	check("", nil)
	for _, state := range []struct {
		epoch     string
		saturated *bool
	}{{"first", proto.Bool(false)}, {"first", proto.Bool(true)}, {"replacement", proto.Bool(false)}, {"", nil}} {
		send(&management.HunterStats{CounterEpoch: state.epoch, CountersSaturated: state.saturated})
		check(state.epoch, state.saturated)
		send(nil)
		check(state.epoch, state.saturated)
	}
	send(&management.HunterStats{CounterEpoch: "old-run", CountersSaturated: proto.Bool(true)})
	t.Run("hunter cannot publish terminal receiver telemetry", func(t *testing.T) {
		sender := &management.RawPacketDeliveryCounters{Epoch: "source", BatchSendAttempts: 3}
		send(&management.HunterStats{RawPackets: &management.RawPacketStatus{
			Delivery: sender,
			Receiver: &management.RawPacketReceiverCounters{Version: 1, CounterEpoch: "foreign", DuplicatePacketProducts: 21},
		}})
		response, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
		require.NoError(t, err)
		topo, err := client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Nil(t, response.GetProcessorStats().GetRawPackets().GetReceiver(), "processor has no terminal custody store")
		require.Len(t, response.Hunters, 1)
		require.Len(t, topo.GetProcessor().GetHunters(), 1)
		for _, h := range []*management.ConnectedHunter{response.Hunters[0], topo.Processor.Hunters[0]} {
			require.Nil(t, h.GetStats().GetRawPackets().GetReceiver())
			require.True(t, proto.Equal(sender, h.GetStats().GetRawPackets().GetDelivery()))
			encoded, err := statusclient.HunterToJSON(h, false)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "foreign")
			require.Contains(t, string(encoded), "batch_send_attempts")
		}
	})
	register()
	check("", nil)
}
