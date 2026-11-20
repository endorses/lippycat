//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"math"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestPacketReceiptCountersActualTLSIngressStatusTopologyAndReplay(t *testing.T) {
	pki := newRelayTestPKI(t)
	serverPair, certificate, key := pki.identity(t, "central")
	store := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: "central", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 4096, MaxRecords: 4, MaxSessions: 4, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(store))
	p, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: certificate, TLSKeyFile: key, TLSCAFile: pki.caFile, PacketCustody: PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: "central", SigningCertificate: certificate, SigningKey: key}})
	require.NoError(t, err)
	address := serveRelayTestProcessor(t, p, serverPair, pki.pool)
	clientPair, _, _ := pki.identity(t, "edge")
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{clientPair}, RootCAs: pki.pool})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	managementClient := management.NewManagementServiceClient(conn)
	register := func() *management.RegistrationResponse {
		t.Helper()
		response, err := managementClient.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
		require.NoError(t, err)
		return response
	}
	registration := register()
	check := func() (*management.ConnectedHunter, *management.PacketWorkCounters) {
		t.Helper()
		response, err := managementClient.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
		require.NoError(t, err)
		require.Len(t, response.Hunters, 1)
		h := response.Hunters[0]
		require.True(t, processorcount.ValidReceipt(h.PacketReceiptCounters))
		topology, err := managementClient.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, topology.Processor.Hunters, 1)
		require.True(t, proto.Equal(h.PacketReceiptCounters, topology.Processor.Hunters[0].PacketReceiptCounters))
		work := response.ProcessorStats.PacketWorkCounters
		require.True(t, processorcount.ValidWork(work))
		require.True(t, proto.Equal(work, topology.Processor.PacketWorkCounters))
		require.Equal(t, response.ProcessorStats.TotalPacketsReceived, work.ProcessedPacketProducts)
		require.Equal(t, response.ProcessorStats.TotalPacketsForwarded, work.UpstreamHandedOffPacketProducts)
		hunterJSON, err := statusclient.HuntersToJSON(response.Hunters, false)
		require.NoError(t, err)
		var hunters []struct {
			Receipt *management.PacketReceiptCounters `json:"packet_receipt_counters"`
		}
		require.NoError(t, json.Unmarshal(hunterJSON, &hunters))
		require.Len(t, hunters, 1)
		require.True(t, proto.Equal(h.PacketReceiptCounters, hunters[0].Receipt))
		statusJSON, err := statusclient.StatusResponseToJSON(response, false)
		require.NoError(t, err)
		topologyJSON, err := statusclient.TopologyToJSON(topology, false)
		require.NoError(t, err)
		for _, encoded := range [][]byte{statusJSON, topologyJSON} {
			var decoded struct {
				Work *management.PacketWorkCounters `json:"packet_work_counters"`
			}
			require.NoError(t, json.Unmarshal(encoded, &decoded))
			require.True(t, proto.Equal(work, decoded.Work))
		}
		return h, work
	}
	initial, work := check()
	require.Zero(t, initial.PacketReceiptCounters.AcceptedPacketProducts)
	require.False(t, initial.PacketReceiptCounters.CountersSaturated)
	require.False(t, initial.GetSourceStatsReported())
	require.Zero(t, work.ProcessedPacketProducts)
	initialEpoch, workEpoch := initial.PacketReceiptCounters.CounterEpoch, work.CounterEpoch
	// Seed only the existing receipt observation at its public exact-owner
	// boundary; subsequent increments below come from actual mTLS packet ingress.
	contract, ok := p.hunterManager.AdmitPacketStream("edge")
	require.True(t, ok)
	require.NoError(t, p.hunterManager.RecordPacketReceipt(ctx, "edge", contract, math.MaxUint64-2))
	stream, err := data.NewDataServiceClient(conn).StreamPackets(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(receiptOwnershipBatch("edge", 1)))
	_, err = stream.Recv()
	require.NoError(t, err)
	first, work := check()
	require.Equal(t, uint64(math.MaxUint64-1), first.PacketReceiptCounters.AcceptedPacketProducts)
	require.False(t, first.PacketReceiptCounters.CountersSaturated)
	require.Zero(t, first.Stats.PacketsCaptured, "BatchStats never becomes source heartbeat counters")
	require.Empty(t, first.Stats.CounterEpoch)
	require.EqualValues(t, 1, work.ProcessedPacketProducts)

	beat, err := managementClient.Heartbeat(ctx)
	require.NoError(t, err)
	require.NoError(t, beat.Send(&management.HunterHeartbeat{HunterId: "edge", HeartbeatGeneration: registration.HeartbeatGeneration, Stats: &management.HunterStats{PacketsCaptured: 777, CounterEpoch: "source-counter", CountersSaturated: proto.Bool(false)}}))
	_, err = beat.Recv()
	require.NoError(t, err)
	reliable, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx)
	require.NoError(t, err)
	id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "retained-session", CaptureEpoch: "retained-capture", DestinationId: "central", AckScope: "central"}
	require.NoError(t, reliable.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id}))
	_, err = reliable.Recv()
	require.NoError(t, err)
	retained := receiptOwnershipBatch("edge", 1)
	retained.ProducerSessionId, retained.CaptureEpoch = id.ProducerSessionId, id.CaptureEpoch
	for range 2 {
		require.NoError(t, reliable.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, Batch: retained}))
		_, err = reliable.Recv()
		require.NoError(t, err)
		h, work := check()
		require.Equal(t, uint64(math.MaxUint64), h.PacketReceiptCounters.AcceptedPacketProducts)
		require.False(t, h.PacketReceiptCounters.CountersSaturated, "duplicate contributes zero, so exact maximum remains exact")
		require.Equal(t, initialEpoch, h.PacketReceiptCounters.CounterEpoch)
		require.EqualValues(t, 777, h.Stats.PacketsCaptured)
		require.Equal(t, "source-counter", h.Stats.CounterEpoch)
		require.False(t, h.Stats.GetCountersSaturated())
		require.EqualValues(t, 1, work.ProcessedPacketProducts, "retained custody is not local processing")
	}
	require.NoError(t, reliable.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, LossGeneration: 1, Losses: []*data.RawPacketLossRange{{First: 2, Last: 2}}}))
	_, err = reliable.Recv()
	require.NoError(t, err)
	h, _ := check()
	require.False(t, h.PacketReceiptCounters.CountersSaturated, "accepted loss control contributes zero packet products")
	require.NoError(t, stream.Send(receiptOwnershipBatch("edge", 2)))
	_, err = stream.Recv()
	require.NoError(t, err)
	h, work = check()
	require.Equal(t, uint64(math.MaxUint64), h.PacketReceiptCounters.AcceptedPacketProducts)
	require.True(t, h.PacketReceiptCounters.CountersSaturated)
	require.False(t, h.Stats.GetCountersSaturated(), "receipt overflow cannot qualify source counters")
	require.EqualValues(t, 2, work.ProcessedPacketProducts)
	require.False(t, work.ProcessedSaturated)
	require.Equal(t, workEpoch, work.CounterEpoch)

	register()
	successor, _ := check()
	require.Zero(t, successor.PacketReceiptCounters.AcceptedPacketProducts)
	require.NotEqual(t, initialEpoch, successor.PacketReceiptCounters.CounterEpoch)
	require.False(t, successor.PacketReceiptCounters.CountersSaturated)
	require.NoError(t, stream.Send(receiptOwnershipBatch("edge", 3)))
	_, err = stream.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	p.subscriberManager.Add("counter-retained-replay")
	consumerCtx, stopConsumer := context.WithCancel(ctx)
	p.startPacketCustody(consumerCtx)
	require.Eventually(t, func() bool { pending, err := p.packetCustody.store.Pending(2); return err == nil && len(pending) == 0 }, 5*time.Second, time.Millisecond)
	stopConsumer()
	p.packetCustody.wg.Wait()
	after, work := check()
	require.True(t, proto.Equal(successor.PacketReceiptCounters, after.PacketReceiptCounters), "late retained processing cannot mutate the successor network receipt owner")
	require.EqualValues(t, 3, work.ProcessedPacketProducts)
	require.Equal(t, workEpoch, work.CounterEpoch)
	require.False(t, work.ProcessedSaturated)
	require.Zero(t, work.UpstreamHandedOffPacketProducts)
	require.NoError(t, reliable.CloseSend())
	require.NoError(t, beat.CloseSend())
}
