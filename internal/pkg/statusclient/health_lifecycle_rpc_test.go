//go:build processor || tap || all

package statusclient_test

import (
	"context"
	"encoding/json"
	"math"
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

func TestReportedHealthAndSelectionReachProcessorStatusAndTopologyJSON(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	p, err := processor.New(processor.Config{ListenAddr: "127.0.0.1:0", ProcessorID: "health-status", FilterFile: filepath.Join(dir, "filters.yaml")})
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
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client := management.NewManagementServiceClient(conn)
	registration, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", Hostname: "host"})
	require.NoError(t, err)
	require.True(t, registration.Accepted)
	check := func(health management.HunterStatus, selection *management.ProcessorSelectionStatus) {
		t.Helper()
		status, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: registration.AssignedId})
		require.NoError(t, err)
		topology, err := client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, status.Hunters, 1)
		require.Len(t, topology.Processor.Hunters, 1)
		for _, h := range []*management.ConnectedHunter{status.Hunters[0], topology.Processor.Hunters[0]} {
			require.Equal(t, health, h.Status)
			require.True(t, proto.Equal(selection, h.Stats.ProcessorSelection))
			wire, err := statusclient.HunterToJSON(h, false)
			require.NoError(t, err)
			var got struct {
				Status string                     `json:"status"`
				Stats  map[string]json.RawMessage `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(wire, &got))
			want := map[management.HunterStatus]string{management.HunterStatus_STATUS_WARNING: "warning", management.HunterStatus_STATUS_HEALTHY: "healthy", management.HunterStatus_STATUS_ERROR: "error", management.HunterStatus_STATUS_STOPPING: "stopping"}[health]
			require.Equal(t, want, got.Status)
			if selection == nil {
				require.NotContains(t, got.Stats, "processor_selection")
			} else {
				var details map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(got.Stats["processor_selection"], &details))
				var state string
				require.NoError(t, json.Unmarshal(details["state"], &state))
				require.Equal(t, selection.State, state)
				if selection.FailoverCountSaturated == nil {
					require.NotContains(t, details, "failover_count_saturated")
				} else {
					var saturated bool
					require.NoError(t, json.Unmarshal(details["failover_count_saturated"], &saturated))
					require.Equal(t, selection.GetFailoverCountSaturated(), saturated)
					var count uint64
					require.NoError(t, json.Unmarshal(details["failover_count"], &count))
					require.Equal(t, selection.FailoverCount, count)
				}
			}
		}
	}
	check(management.HunterStatus_STATUS_WARNING, nil)
	heartbeat, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	send := func(health management.HunterStatus, stats *management.HunterStats) {
		t.Helper()
		require.NoError(t, heartbeat.Send(&management.HunterHeartbeat{HunterId: registration.AssignedId, Status: health, TimestampNs: time.Now().UnixNano(), Stats: stats}))
		_, err := heartbeat.Recv()
		require.NoError(t, err)
	}
	selection := &management.ProcessorSelectionStatus{State: "connected", Reason: "initial policy installed", ActiveEndpoint: "processor:55555", Candidates: []string{"processor:55555"}}
	for _, health := range []management.HunterStatus{management.HunterStatus_STATUS_HEALTHY, management.HunterStatus_STATUS_ERROR, management.HunterStatus_STATUS_WARNING, management.HunterStatus_STATUS_STOPPING} {
		send(health, &management.HunterStats{ProcessorSelection: selection})
		check(health, selection)
	}
	selection.FailoverCount = math.MaxUint64
	for _, saturated := range []*bool{proto.Bool(false), proto.Bool(true), nil} {
		selection.FailoverCountSaturated = saturated
		send(management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{ProcessorSelection: selection})
		check(management.HunterStatus_STATUS_HEALTHY, selection)
	}
	send(management.HunterStatus_STATUS_HEALTHY, nil)
	check(management.HunterStatus_STATUS_HEALTHY, selection)
	send(management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	check(management.HunterStatus_STATUS_HEALTHY, nil)
	registration, err = client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: registration.AssignedId, Hostname: "replacement"})
	require.NoError(t, err)
	require.True(t, registration.Accepted)
	check(management.HunterStatus_STATUS_WARNING, nil)
	require.NoError(t, heartbeat.CloseSend())
}
