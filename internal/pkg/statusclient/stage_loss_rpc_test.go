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

func TestProcessorHeartbeatStageLossesReachStatusJSON(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	p, err := processor.New(processor.Config{ListenAddr: "127.0.0.1:0", ProcessorID: "loss-status", FilterFile: filepath.Join(dir, "filters.yaml")})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, p.Shutdown()) })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	management.RegisterManagementServiceServer(server, p)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-done) })
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := management.NewManagementServiceClient(conn)
	registration, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", Hostname: "edge-host"})
	require.NoError(t, err)
	require.True(t, registration.Accepted)
	checkAvailability := func(want bool) {
		t.Helper()
		reply, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: registration.AssignedId})
		require.NoError(t, err)
		require.Len(t, reply.Hunters, 1)
		require.NotNil(t, reply.Hunters[0].SourceStatsReported)
		require.Equal(t, want, *reply.Hunters[0].SourceStatsReported)
		require.NotNil(t, reply.Hunters[0].Stats, "processor-owned stats remain available")
		topology, err := client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, topology.Processor.Hunters, 1)
		require.NotNil(t, topology.Processor.Hunters[0].SourceStatsReported)
		require.Equal(t, want, *topology.Processor.Hunters[0].SourceStatsReported)
	}
	checkAvailability(false)
	heartbeat, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	sendReport := func(stats *management.HunterStats) {
		t.Helper()
		require.NoError(t, heartbeat.Send(&management.HunterHeartbeat{HunterId: registration.AssignedId, TimestampNs: time.Now().UnixNano(), Stats: stats}))
		_, err := heartbeat.Recv()
		require.NoError(t, err)
	}
	sendReport(nil)
	checkAvailability(false)
	sendReport(&management.HunterStats{})
	checkAvailability(true)
	// Acknowledgement is the observation barrier: status must reflect the exact
	// reported stage counts while aggregate packet loss remains zero.
	require.NoError(t, heartbeat.Send(&management.HunterHeartbeat{HunterId: registration.AssignedId, TimestampNs: time.Now().UnixNano(), Stats: &management.HunterStats{CaptureLosses: 1, AnalysisLosses: 2, QueueLosses: 3, UnsupportedKindLosses: 4, TransportLosses: 5}}))
	_, err = heartbeat.Recv()
	require.NoError(t, err)
	checkAvailability(true)
	sendReport(nil)
	checkAvailability(true)
	status, err := statusclient.NewStatusClient(statusclient.ClientConfig{Address: listener.Addr().String()})
	require.NoError(t, err)
	defer func() { require.NoError(t, status.Close()) }()
	hunters, err := status.GetHunters(registration.AssignedId)
	require.NoError(t, err)
	require.Len(t, hunters, 1)
	wire, err := statusclient.HunterToJSON(hunters[0], false)
	require.NoError(t, err)
	// The complete stats object includes floating CPU fields, so decode only the
	// exact stage keys rather than coercing the whole object to integers.
	var envelope struct {
		Stats map[string]json.RawMessage `json:"stats"`
	}
	require.NoError(t, json.Unmarshal(wire, &envelope))
	for key, want := range map[string]uint64{"capture_losses": 1, "analysis_losses": 2, "queue_losses": 3, "unsupported_kind_losses": 4, "transport_losses": 5, "packets_dropped": 0} {
		var actual uint64
		require.NoError(t, json.Unmarshal(envelope.Stats[key], &actual))
		require.Equal(t, want, actual, key)
	}
	checkRetirement := func(want *uint64) {
		t.Helper()
		reply, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: registration.AssignedId})
		require.NoError(t, err)
		topology, err := client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, reply.Hunters, 1)
		require.Len(t, topology.Processor.Hunters, 1)
		for _, h := range []*management.ConnectedHunter{reply.Hunters[0], topology.Processor.Hunters[0]} {
			require.Equal(t, want, h.Stats.RetirementDiscards)
			wire, err := statusclient.HunterToJSON(h, false)
			require.NoError(t, err)
			var output struct {
				Stats map[string]json.RawMessage `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(wire, &output))
			if want == nil {
				require.NotContains(t, output.Stats, "retirement_discards")
			} else {
				var value uint64
				require.NoError(t, json.Unmarshal(output.Stats["retirement_discards"], &value))
				require.Equal(t, *want, value)
			}
		}
	}
	checkRetirement(nil)
	for _, count := range []*uint64{proto.Uint64(0), proto.Uint64(7)} {
		for i := 0; i < 2; i++ {
			sendReport(&management.HunterStats{RetirementDiscards: count, PacketsDropped: *count + 3, BatchChannelDrops: 3})
			checkRetirement(count)
		}
		sendReport(nil)
		checkRetirement(count)
	}
	sendReport(&management.HunterStats{})
	checkRetirement(nil)
	checkQueueRefusals := func(want *uint64) {
		t.Helper()
		reply, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: registration.AssignedId})
		require.NoError(t, err)
		topology, err := client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, reply.Hunters, 1)
		require.Len(t, topology.Processor.Hunters, 1)
		for _, h := range []*management.ConnectedHunter{reply.Hunters[0], topology.Processor.Hunters[0]} {
			require.Equal(t, want, h.Stats.BatchQueueRefusedPacketProducts)
			wire, err := statusclient.HunterToJSON(h, false)
			require.NoError(t, err)
			var output struct {
				Stats map[string]json.RawMessage `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(wire, &output))
			if want == nil {
				require.NotContains(t, output.Stats, "batch_queue_refused_packet_products")
			} else {
				var value uint64
				require.NoError(t, json.Unmarshal(output.Stats["batch_queue_refused_packet_products"], &value))
				require.Equal(t, *want, value)
			}
		}
	}
	checkQueueRefusals(nil)
	for _, count := range []*uint64{proto.Uint64(0), proto.Uint64(7)} {
		for i := 0; i < 2; i++ {
			sendReport(&management.HunterStats{BatchQueueRefusedPacketProducts: count, PacketsDropped: *count + 3, BatchChannelDrops: *count + 3})
			checkQueueRefusals(count)
		}
		sendReport(nil)
		checkQueueRefusals(count)
	}
	sendReport(&management.HunterStats{})
	checkQueueRefusals(nil)
	checkCaptureRetirement := func(want *uint64) {
		t.Helper()
		reply, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: registration.AssignedId})
		require.NoError(t, err)
		topology, err := client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, reply.Hunters, 1)
		require.Len(t, topology.Processor.Hunters, 1)
		for _, h := range []*management.ConnectedHunter{reply.Hunters[0], topology.Processor.Hunters[0]} {
			require.Equal(t, want, h.Stats.CaptureQueueRetiredPacketProducts)
			wire, err := statusclient.HunterToJSON(h, false)
			require.NoError(t, err)
			var output struct {
				Stats map[string]json.RawMessage `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(wire, &output))
			if want == nil {
				require.NotContains(t, output.Stats, "capture_queue_retired_packet_products")
			} else {
				var value uint64
				require.NoError(t, json.Unmarshal(output.Stats["capture_queue_retired_packet_products"], &value))
				require.Equal(t, *want, value)
			}
		}
	}
	checkCaptureRetirement(nil)
	for _, count := range []*uint64{proto.Uint64(0), proto.Uint64(7)} {
		for i := 0; i < 2; i++ {
			sendReport(&management.HunterStats{CaptureQueueRetiredPacketProducts: count, PacketsDropped: 3, BatchChannelDrops: 3})
			checkCaptureRetirement(count)
		}
		sendReport(nil)
		checkCaptureRetirement(count)
	}
	sendReport(&management.HunterStats{})
	checkCaptureRetirement(nil)
	registration, err = client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: registration.AssignedId, Hostname: "replacement"})
	require.NoError(t, err)
	require.True(t, registration.Accepted)
	checkAvailability(false)
	checkRetirement(nil)
	checkQueueRefusals(nil)
	checkCaptureRetirement(nil)
	require.NoError(t, heartbeat.CloseSend())
}
