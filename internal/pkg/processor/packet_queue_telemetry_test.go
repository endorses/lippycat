//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

func TestPacketQueueSnapshotsActualTLSHeartbeatAndBatchReportsRemainIndependent(t *testing.T) {
	pki := newRelayTestPKI(t)
	pair, certificate, key := pki.identity(t, "central")
	filterDirectory := t.TempDir()
	require.NoError(t, os.Chmod(filterDirectory, 0700))
	p, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(filterDirectory, "filters.yaml"), TLSEnabled: true, TLSClientAuth: true, TLSCertFile: certificate, TLSKeyFile: key, TLSCAFile: pki.caFile})
	require.NoError(t, err)
	address := serveRelayTestProcessor(t, p, pair, pki.pool)
	clientPair, _, _ := pki.identity(t, "edge")
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{clientPair}, RootCAs: pki.pool})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	mgmt := management.NewManagementServiceClient(conn)
	registration, err := mgmt.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	require.True(t, registration.Accepted)
	hb, err := mgmt.Heartbeat(ctx)
	require.NoError(t, err)
	send := func(value *management.HunterStats) {
		t.Helper()
		require.NoError(t, hb.Send(&management.HunterHeartbeat{HunterId: "edge", HeartbeatGeneration: registration.HeartbeatGeneration, Stats: value}))
		_, err := hb.Recv()
		require.NoError(t, err)
	}
	batchQueues := &data.PacketQueueTelemetry{HoldingsAvailable: proto.Bool(true), Holdings: []*data.PacketHoldingObservation{{Kind: 1, OwnerEpoch: "old-registry", ActiveOwners: 1, Available: true, PacketProducts: 2, PacketCapacity: proto.Uint64(8), BatchSlots: 1, BatchCapacity: proto.Uint64(1)}}, Version: 2, Capture: &data.CapturePacketQueues{OwnerEpoch: "old-capture", RegularLen: 2, RegularCapacity: 8}, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "old-forward", ReservedBytes: 11, ByteLimit: 100, BackingBytes: 7, CreditBytes: 4, MetadataBytes: proto.Uint64(0)}}
	stream, err := data.NewDataServiceClient(conn).StreamPackets(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&data.PacketBatch{HunterId: "edge", ProducerSessionId: "session", CaptureEpoch: "old-capture", Sequence: 1, Stats: &data.BatchStats{CounterEpoch: "old-source", PacketQueues: batchQueues}}))
	_, err = stream.Recv()
	require.NoError(t, err)
	check := func(want *data.PacketQueueTelemetry) {
		t.Helper()
		reply, err := mgmt.GetHunterStatus(ctx, &management.StatusRequest{})
		require.NoError(t, err)
		topology, err := mgmt.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, reply.Hunters, 1)
		require.Len(t, topology.Processor.Hunters, 1)
		for _, pretty := range []bool{false, true} {
			raw, err := statusclient.TopologyToJSON(topology, pretty)
			require.NoError(t, err)
			var rendered struct {
				Hunters []struct {
					Stats struct {
						PacketQueues *data.PacketQueueTelemetry `json:"packet_queues"`
					} `json:"stats"`
				} `json:"hunters"`
			}
			require.NoError(t, json.Unmarshal(raw, &rendered))
			require.Len(t, rendered.Hunters, 1)
			require.True(t, proto.Equal(want, rendered.Hunters[0].Stats.PacketQueues))
		}
		for _, h := range []*management.ConnectedHunter{reply.Hunters[0], topology.Processor.Hunters[0]} {
			require.True(t, proto.Equal(want, h.Stats.PacketQueues))
			for _, pretty := range []bool{false, true} {
				raw, err := statusclient.HunterToJSON(h, pretty)
				require.NoError(t, err)
				var decoded struct {
					Stats struct {
						PacketQueues *data.PacketQueueTelemetry `json:"packet_queues"`
					} `json:"stats"`
				}
				require.NoError(t, json.Unmarshal(raw, &decoded))
				require.True(t, proto.Equal(want, decoded.Stats.PacketQueues))
			}
		}
		for _, set := range []*management.PacketBatchReportSet{reply.ProcessorStats.PacketBatchReports, topology.Processor.PacketBatchReports} {
			require.Len(t, set.Reports, 1)
			require.True(t, proto.Equal(batchQueues, set.Reports[0].Stats.PacketQueues), "last received batch is independent of live heartbeat and never accumulated")
		}
	}
	check(nil)
	for _, snapshot := range []*data.PacketQueueTelemetry{{Version: 2, Capture: &data.CapturePacketQueues{OwnerEpoch: "held-capture"}, HoldingsAvailable: proto.Bool(true), Holdings: []*data.PacketHoldingObservation{{Kind: 2, OwnerEpoch: "registry", ActiveOwners: 1, Available: true, PacketProducts: 3, BatchSlots: 1, BatchCapacity: proto.Uint64(1)}}}, {Version: 2, Capture: &data.CapturePacketQueues{OwnerEpoch: "held-empty"}, HoldingsAvailable: proto.Bool(true)}, {Version: 2, Capture: &data.CapturePacketQueues{OwnerEpoch: "metadata-capture"}, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "metadata-pool", ReservedBytes: 12, ByteLimit: 100, BackingBytes: 3, CreditBytes: 2, MetadataBytes: proto.Uint64(7)}}, {Version: 1, Capture: &data.CapturePacketQueues{OwnerEpoch: "current-zero"}}, {Version: 99, Capture: &data.CapturePacketQueues{OwnerEpoch: "future", RegularLen: 13}, InputPayload: &data.CaptureInputPayloadReservation{OwnerEpoch: "input", ReservedBytes: 17, RegularReservedBytes: 5}, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "forward", ReservedBytes: 17, BackingBytes: 13, CreditBytes: 4}, BatchQueue: &data.PacketBatchQueue{OwnerEpoch: "batch", Len: 3, Capacity: 7}}} {
		snapshot.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 7})
		snapshot.Capture.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 8})
		want := packetqueuetelemetry.Clone(snapshot)
		send(&management.HunterStats{CounterEpoch: "current-source", PacketQueues: snapshot})
		check(want)
		send(nil)
		check(want)
	}
	send(&management.HunterStats{CounterEpoch: "older-peer"})
	check(nil)
	require.NoError(t, stream.CloseSend())
	require.NoError(t, hb.CloseSend())
}
