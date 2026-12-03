//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/batchreport"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestPacketBatchReportsActualTLSDirectRelayReliableStatusAndTopology(t *testing.T) {
	pki := newRelayTestPKI(t)
	pair, cert, key := pki.identity(t, "central")
	store := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: "central", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 4096, MaxRecords: 16, MaxSessions: 4, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(store))
	p, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: cert, TLSKeyFile: key, TLSCAFile: pki.caFile, RelayOrigins: map[string][]string{"relay": {"origin"}}, PacketCustody: PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: "central", SigningCertificate: cert, SigningKey: key}})
	require.NoError(t, err)
	address := serveRelayTestProcessor(t, p, pair, pki.pool)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	connection := func(id string) *grpc.ClientConn {
		clientPair, _, _ := pki.identity(t, id)
		conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{clientPair}, RootCAs: pki.pool})))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close()) })
		return conn
	}
	directConn := connection("edge")
	managementClient := management.NewManagementServiceClient(directConn)
	registration, err := managementClient.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	check := func() *management.PacketBatchReportSet {
		t.Helper()
		response, err := managementClient.GetHunterStatus(ctx, &management.StatusRequest{})
		require.NoError(t, err)
		topology, err := managementClient.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.True(t, batchreport.ValidSet(response.ProcessorStats.PacketBatchReports))
		require.True(t, proto.Equal(response.ProcessorStats.PacketBatchReports, topology.Processor.PacketBatchReports))
		statusJSON, err := statusclient.StatusResponseToJSON(response, false)
		require.NoError(t, err)
		topologyJSON, err := statusclient.TopologyToJSON(topology, false)
		require.NoError(t, err)
		for _, raw := range [][]byte{statusJSON, topologyJSON} {
			var decoded struct {
				Reports *management.PacketBatchReportSet `json:"packet_batch_reports"`
			}
			require.NoError(t, json.Unmarshal(raw, &decoded))
			require.True(t, proto.Equal(response.ProcessorStats.PacketBatchReports, decoded.Reports), "actual RPC snapshot survives JSON projection, including the source counter epoch")
		}
		return response.ProcessorStats.PacketBatchReports
	}
	require.Empty(t, check().Reports)
	batch := &data.PacketBatch{HunterId: "edge", ProducerSessionId: "session", CaptureEpoch: "capture", Sequence: 9, TimestampNs: -123, Stats: &data.BatchStats{BestEffortHandedOffPacketProducts: proto.Uint64(6), ObservedCaptureBoundaryRefusedAttempts: proto.Uint64(2), SendErrorPacketProducts: proto.Uint64(4), SelectionRevalidationRejectedPacketProducts: proto.Uint64(5), TotalCaptured: 17, Dropped: 11, BatchChannelDrops: 11, CounterEpoch: "batch-counter", QueueGaugesAvailable: proto.Bool(false), BufferUsageAvailable: proto.Bool(false), CountersSaturated: proto.Bool(true)}}
	batch.Stats.ApplicationFilterRejectedPacketProducts = proto.Uint64(15)
	batch.Stats.ShutdownDiscardedPacketProducts = proto.Uint64(3)
	batch.Stats.ManagerRetirementDiscardedPacketProducts = proto.Uint64(7)
	batch.Stats.ForwardingRepresentationRefusedPacketProducts = proto.Uint64(11)
	batch.Stats.BestEffortNoStreamPacketProducts = proto.Uint64(19)
	batch.Stats.BestEffortEncodingErrorPacketProducts = proto.Uint64(0)
	batch.Stats.BestEffortDiskWriteFailedPacketProducts = proto.Uint64(12)
	batch.Stats.BestEffortDiskCapacityRefusedPacketProducts = proto.Uint64(5)
	batch.Stats.DnsAnalysisLostOriginalRecords = proto.Uint64(3)
	batch.Stats.PacketAnalysisLostOriginalRecords = proto.Uint64(9)
	batch.Stats.BestEffortDiskReplayDiscardedPacketProducts = proto.Uint64(7)
	batch.Stats.ForwardingPayloadRefusedPacketProducts = proto.Uint64(7)
	batch.Stats.ForwardingMetadataRefusedPacketProducts = proto.Uint64(9)
	batch.Stats.BestEffortDiskReplayDiscardedUnknownRecords = proto.Uint64(0)
	batch.Stats.BestEffortDiskShutdownDiscardedUnknownRecords = proto.Uint64(0)
	batch.Stats.BestEffortDiskRetirementDiscardedUnknownRecords = proto.Uint64(3)
	direct, err := data.NewDataServiceClient(directConn).StreamPackets(ctx)
	require.NoError(t, err)
	require.NoError(t, direct.Send(batch))
	_, err = direct.Recv()
	require.NoError(t, err)
	reports := check()
	require.Len(t, reports.Reports, 1)
	first := reports.Reports[0]
	require.Equal(t, management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT, first.Ingress)
	require.Equal(t, "edge", first.PeerId)
	require.EqualValues(t, 17, first.Stats.TotalCaptured)
	require.Equal(t, proto.Uint64(15), first.Stats.ApplicationFilterRejectedPacketProducts)
	require.NotNil(t, first.Stats.SelectionRevalidationRejectedPacketProducts)
	require.EqualValues(t, 5, first.Stats.GetSelectionRevalidationRejectedPacketProducts())
	require.EqualValues(t, 4, first.Stats.GetSendErrorPacketProducts())
	require.EqualValues(t, 6, first.Stats.GetBestEffortHandedOffPacketProducts())
	require.Equal(t, proto.Uint64(2), first.Stats.ObservedCaptureBoundaryRefusedAttempts)
	require.Equal(t, proto.Uint64(3), first.Stats.ShutdownDiscardedPacketProducts)
	require.Equal(t, proto.Uint64(7), first.Stats.ManagerRetirementDiscardedPacketProducts)
	require.Equal(t, proto.Uint64(11), first.Stats.ForwardingRepresentationRefusedPacketProducts)
	require.Equal(t, proto.Uint64(19), first.Stats.BestEffortNoStreamPacketProducts)
	require.Equal(t, proto.Uint64(0), first.Stats.BestEffortEncodingErrorPacketProducts)
	require.Equal(t, proto.Uint64(12), first.Stats.BestEffortDiskWriteFailedPacketProducts)
	require.Equal(t, proto.Uint64(5), first.Stats.BestEffortDiskCapacityRefusedPacketProducts)
	require.Equal(t, proto.Uint64(3), first.Stats.DnsAnalysisLostOriginalRecords)
	require.Equal(t, proto.Uint64(9), first.Stats.PacketAnalysisLostOriginalRecords)
	require.Equal(t, proto.Uint64(7), first.Stats.BestEffortDiskReplayDiscardedPacketProducts)
	require.Equal(t, proto.Uint64(7), first.Stats.ForwardingPayloadRefusedPacketProducts)
	require.Equal(t, proto.Uint64(9), first.Stats.ForwardingMetadataRefusedPacketProducts)
	require.Equal(t, proto.Uint64(0), first.Stats.BestEffortDiskReplayDiscardedUnknownRecords)
	require.Equal(t, proto.Uint64(0), first.Stats.BestEffortDiskShutdownDiscardedUnknownRecords)
	require.Equal(t, proto.Uint64(3), first.Stats.BestEffortDiskRetirementDiscardedUnknownRecords)
	require.EqualValues(t, -123, first.BatchCreatedNs)
	require.NotZero(t, first.ReceivedAtNs)
	ownerEpoch := first.OwnerEpoch
	beat, err := managementClient.Heartbeat(ctx)
	require.NoError(t, err)
	require.NoError(t, beat.Send(&management.HunterHeartbeat{
		HunterId: "edge", HeartbeatGeneration: registration.HeartbeatGeneration,
		Stats: &management.HunterStats{
			PacketsCaptured: 900, CounterEpoch: "heartbeat-counter",
			ApplicationFilterRejectedPacketProducts:         proto.Uint64(4),
			BestEffortNoStreamPacketProducts:                proto.Uint64(0),
			BestEffortEncodingErrorPacketProducts:           proto.Uint64(13),
			BestEffortDiskWriteFailedPacketProducts:         proto.Uint64(0),
			BestEffortDiskCapacityRefusedPacketProducts:     proto.Uint64(4),
			DnsAnalysisLostOriginalRecords:                  proto.Uint64(0),
			PacketAnalysisLostOriginalRecords:               proto.Uint64(0),
			BestEffortDiskReplayDiscardedPacketProducts:     proto.Uint64(0),
			ForwardingPayloadRefusedPacketProducts:          proto.Uint64(0),
			ForwardingMetadataRefusedPacketProducts:         proto.Uint64(0),
			BestEffortDiskReplayDiscardedUnknownRecords:     proto.Uint64(2),
			BestEffortDiskShutdownDiscardedUnknownRecords:   proto.Uint64(7),
			BestEffortDiskRetirementDiscardedUnknownRecords: proto.Uint64(0),
			ForwardingRepresentationRefusedPacketProducts:   proto.Uint64(0),
			ShutdownDiscardedPacketProducts:                 proto.Uint64(0),
			BestEffortHandedOffPacketProducts:               proto.Uint64(0),
			ObservedCaptureBoundaryRefusedAttempts:          proto.Uint64(0),
			SendErrorPacketProducts:                         proto.Uint64(0),
			SelectionRevalidationRejectedPacketProducts:     proto.Uint64(0),
		},
	}))
	_, err = beat.Recv()
	require.NoError(t, err)
	require.True(t, proto.Equal(reports, check()), "heartbeat does not merge or refresh packet snapshots")
	response, err := managementClient.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
	require.NoError(t, err)
	topology, err := managementClient.GetTopology(ctx, &management.TopologyRequest{})
	require.NoError(t, err)
	for _, hunters := range [][]*management.ConnectedHunter{response.Hunters, topology.Processor.Hunters} {
		require.Len(t, hunters, 1)
		stats := hunters[0].Stats
		require.Equal(t, "heartbeat-counter", stats.CounterEpoch)
		require.Equal(t, proto.Uint64(4), stats.ApplicationFilterRejectedPacketProducts)
		require.Equal(t, proto.Uint64(0), stats.SendErrorPacketProducts)
		require.Equal(t, proto.Uint64(0), stats.BestEffortHandedOffPacketProducts)
		require.Equal(t, proto.Uint64(0), stats.ObservedCaptureBoundaryRefusedAttempts)
		require.Equal(t, proto.Uint64(0), stats.SelectionRevalidationRejectedPacketProducts)
		require.Equal(t, proto.Uint64(0), stats.ShutdownDiscardedPacketProducts)
		require.Nil(t, stats.ManagerRetirementDiscardedPacketProducts)
		require.Equal(t, proto.Uint64(0), stats.ForwardingRepresentationRefusedPacketProducts)
		require.Equal(t, proto.Uint64(0), stats.BestEffortNoStreamPacketProducts)
		require.Equal(t, proto.Uint64(13), stats.BestEffortEncodingErrorPacketProducts)
		require.Equal(t, proto.Uint64(0), stats.BestEffortDiskWriteFailedPacketProducts)
		require.Equal(t, proto.Uint64(4), stats.BestEffortDiskCapacityRefusedPacketProducts)
		require.Equal(t, proto.Uint64(0), stats.DnsAnalysisLostOriginalRecords)
		require.Equal(t, proto.Uint64(0), stats.PacketAnalysisLostOriginalRecords)
		require.Equal(t, proto.Uint64(0), stats.BestEffortDiskReplayDiscardedPacketProducts)
		require.Equal(t, proto.Uint64(0), stats.ForwardingPayloadRefusedPacketProducts)
		require.Equal(t, proto.Uint64(0), stats.ForwardingMetadataRefusedPacketProducts)
		require.Equal(t, proto.Uint64(2), stats.BestEffortDiskReplayDiscardedUnknownRecords)
		require.Equal(t, proto.Uint64(7), stats.BestEffortDiskShutdownDiscardedUnknownRecords)
		require.Equal(t, proto.Uint64(0), stats.BestEffortDiskRetirementDiscardedUnknownRecords)
		require.Zero(t, stats.PacketsDropped)
		require.Zero(t, stats.BatchChannelDrops)
	}
	require.NoError(t, beat.Send(&management.HunterHeartbeat{HunterId: "edge", HeartbeatGeneration: registration.HeartbeatGeneration, Stats: &management.HunterStats{CounterEpoch: "legacy", BatchChannelDrops: 77}}))
	_, err = beat.Recv()
	require.NoError(t, err)
	response, err = managementClient.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
	require.NoError(t, err)
	topology, err = managementClient.GetTopology(ctx, &management.TopologyRequest{})
	require.NoError(t, err)
	for _, stats := range []*management.HunterStats{response.Hunters[0].Stats, topology.Processor.Hunters[0].Stats} {
		require.Equal(t, "legacy", stats.CounterEpoch)
		require.EqualValues(t, 77, stats.BatchChannelDrops)
		require.Nil(t, stats.BestEffortNoStreamPacketProducts)
		require.Nil(t, stats.BestEffortEncodingErrorPacketProducts)
		require.Nil(t, stats.BestEffortDiskWriteFailedPacketProducts)
		require.Nil(t, stats.BestEffortDiskCapacityRefusedPacketProducts)
		require.Nil(t, stats.DnsAnalysisLostOriginalRecords)
		require.Nil(t, stats.PacketAnalysisLostOriginalRecords)
		require.Nil(t, stats.BestEffortDiskReplayDiscardedPacketProducts)
		require.Nil(t, stats.ForwardingPayloadRefusedPacketProducts)
		require.Nil(t, stats.ForwardingMetadataRefusedPacketProducts)
		require.Nil(t, stats.ApplicationFilterRejectedPacketProducts)
		require.Nil(t, stats.BestEffortDiskReplayDiscardedUnknownRecords)
		require.Nil(t, stats.BestEffortDiskShutdownDiscardedUnknownRecords)
		require.Nil(t, stats.BestEffortDiskRetirementDiscardedUnknownRecords)
	}
	require.True(t, proto.Equal(reports, check()))
	batch.Sequence, batch.TimestampNs, batch.Stats = 1, 1<<62, nil
	require.NoError(t, direct.Send(batch))
	_, err = direct.Recv()
	require.NoError(t, err)
	require.Nil(t, check().Reports[0].Stats)
	require.EqualValues(t, 1, check().Reports[0].BatchSequence)
	require.NoError(t, p.downstreamManager.Register("relay", "127.0.0.1:1", "test"))
	relayConn := connection("relay")
	relay, err := data.NewRelayDataServiceClient(relayConn).StreamRelayPackets(ctx)
	require.NoError(t, err)
	require.NoError(t, relay.Send(&data.RelayPacketMessage{ProtocolVersion: 1, RelayId: "relay"}))
	_, err = relay.Recv()
	require.NoError(t, err)
	relayed := &data.PacketBatch{HunterId: "origin", ProducerSessionId: "relayed-session", CaptureEpoch: "relayed-capture", Sequence: 7, Stats: &data.BatchStats{TotalCaptured: 31, CounterEpoch: "relayed-counter", QueueGaugesAvailable: proto.Bool(true)}}
	relayed.Stats.ManagerRetirementDiscardedPacketProducts = proto.Uint64(0)
	relayed.Stats.ForwardingRepresentationRefusedPacketProducts = proto.Uint64(0)
	relayed.Stats.BestEffortEncodingErrorPacketProducts = proto.Uint64(4)
	relayed.Stats.BestEffortDiskReplayDiscardedUnknownRecords = proto.Uint64(3)
	require.NoError(t, relay.Send(&data.RelayPacketMessage{ProtocolVersion: 1, RelayId: "relay", Batch: relayed}))
	_, err = relay.Recv()
	require.NoError(t, err)
	reports = check()
	require.Len(t, reports.Reports, 2)
	require.Equal(t, "origin", reports.Reports[1].SourceId)
	require.Nil(t, reports.Reports[1].Stats.ApplicationFilterRejectedPacketProducts)
	require.Equal(t, "relay", reports.Reports[1].PeerId)
	require.EqualValues(t, 31, reports.Reports[1].Stats.TotalCaptured)
	require.Nil(t, reports.Reports[1].Stats.ShutdownDiscardedPacketProducts)
	require.Equal(t, proto.Uint64(0), reports.Reports[1].Stats.ManagerRetirementDiscardedPacketProducts)
	require.Equal(t, proto.Uint64(0), reports.Reports[1].Stats.ForwardingRepresentationRefusedPacketProducts)
	require.Nil(t, reports.Reports[1].Stats.BestEffortNoStreamPacketProducts)
	require.Equal(t, proto.Uint64(4), reports.Reports[1].Stats.BestEffortEncodingErrorPacketProducts)
	require.Equal(t, proto.Uint64(3), reports.Reports[1].Stats.BestEffortDiskReplayDiscardedUnknownRecords)
	require.Nil(t, reports.Reports[1].Stats.BestEffortDiskWriteFailedPacketProducts)
	require.Nil(t, reports.Reports[1].Stats.BestEffortDiskCapacityRefusedPacketProducts)
	require.Nil(t, reports.Reports[1].Stats.DnsAnalysisLostOriginalRecords)
	require.Nil(t, reports.Reports[1].Stats.PacketAnalysisLostOriginalRecords)
	require.Nil(t, reports.Reports[1].Stats.BestEffortDiskReplayDiscardedPacketProducts)
	require.Nil(t, reports.Reports[1].Stats.ForwardingPayloadRefusedPacketProducts)
	require.Nil(t, reports.Reports[1].Stats.ForwardingMetadataRefusedPacketProducts)
	reliable, err := data.NewReliablePacketServiceClient(relayConn).StreamReliablePackets(ctx)
	require.NoError(t, err)
	id := &data.RawPacketIdentity{SourceId: "origin", ProducerSessionId: "durable-session", CaptureEpoch: "durable-capture", DestinationId: "central", AckScope: "central"}
	require.NoError(t, reliable.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, RelayId: "relay"}))
	_, err = reliable.Recv()
	require.NoError(t, err)
	retained := &data.PacketBatch{HunterId: id.SourceId, ProducerSessionId: id.ProducerSessionId, CaptureEpoch: id.CaptureEpoch, Sequence: 1, Stats: &data.BatchStats{ObservedCaptureBoundaryRefusedAttempts: proto.Uint64(3), SelectionRevalidationRejectedPacketProducts: proto.Uint64(0), TotalCaptured: 73, CounterEpoch: "durable-counter"}}
	retained.Stats.ApplicationFilterRejectedPacketProducts = proto.Uint64(0)
	retained.Stats.ShutdownDiscardedPacketProducts = proto.Uint64(8)
	verifier, err := packetreceipt.LoadVerifier("central", cert)
	require.NoError(t, err)
	retained.Stats.BestEffortNoStreamPacketProducts = proto.Uint64(0)
	for _, duplicate := range []bool{false, true} {
		require.NoError(t, reliable.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, RelayId: "relay", Batch: retained, CurrentCapture: true}))
		response, err := reliable.Recv()
		require.NoError(t, err)
		require.NoError(t, verifier.Verify(response.Receipt, id, retained))
		reports = check()
		require.Len(t, reports.Reports, 2, "same relay-origin cell replaces; producer/session/epoch is not a history key")
		report := reports.Reports[1]
		require.NotNil(t, report.Duplicate)
		require.Equal(t, duplicate, *report.Duplicate)
		require.Equal(t, proto.Uint64(0), report.Stats.ApplicationFilterRejectedPacketProducts)
		require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_DECLARED_CURRENT, report.Replay)
		require.Equal(t, id.ProducerSessionId, report.ProducerSessionId)
		require.Equal(t, proto.Uint64(8), report.Stats.ShutdownDiscardedPacketProducts)
		require.Nil(t, report.Stats.ManagerRetirementDiscardedPacketProducts)
		require.Nil(t, report.Stats.ForwardingRepresentationRefusedPacketProducts)
		require.Equal(t, proto.Uint64(0), report.Stats.BestEffortNoStreamPacketProducts)
		require.Nil(t, report.Stats.BestEffortEncodingErrorPacketProducts)
		require.Nil(t, report.Stats.BestEffortDiskWriteFailedPacketProducts)
		require.Nil(t, report.Stats.BestEffortDiskCapacityRefusedPacketProducts)
		require.Nil(t, report.Stats.DnsAnalysisLostOriginalRecords)
		require.Nil(t, report.Stats.PacketAnalysisLostOriginalRecords)
		require.Nil(t, report.Stats.BestEffortDiskReplayDiscardedPacketProducts)
		require.Nil(t, report.Stats.ForwardingPayloadRefusedPacketProducts)
		require.Nil(t, report.Stats.ForwardingMetadataRefusedPacketProducts)
		require.Nil(t, report.Stats.BestEffortDiskReplayDiscardedUnknownRecords)
		require.EqualValues(t, 73, report.Stats.TotalCaptured)
		require.NotNil(t, report.Stats.SelectionRevalidationRejectedPacketProducts)
		require.Zero(t, report.Stats.GetSelectionRevalidationRejectedPacketProducts())
		require.Equal(t, proto.Uint64(3), report.Stats.ObservedCaptureBoundaryRefusedAttempts)
	}
	reports.Reports[1].Stats.TotalCaptured = 999
	require.EqualValues(t, 73, check().Reports[1].Stats.TotalCaptured)
	// This second retained record represents local restored custody, rather than
	// another network receipt. Draining either record must not publish diagnostics.
	restored := proto.Clone(retained).(*data.PacketBatch)
	restored.Sequence = 2
	restored.Stats = &data.BatchStats{TotalCaptured: 999, CounterEpoch: "restored-not-received"}
	_, duplicate, err := p.packetCustody.store.Accept(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, Batch: restored})
	require.NoError(t, err)
	require.False(t, duplicate)
	beforeDrain := check()
	consumerCtx, stopConsumer := context.WithCancel(ctx)
	p.startPacketCustody(consumerCtx)
	require.Eventually(t, func() bool {
		pending, err := p.packetCustody.store.Pending(3)
		return err == nil && len(pending) == 0
	}, 5*time.Second, time.Millisecond, "accepted retained records must reach the actual local custody consumer")
	stopConsumer()
	p.packetCustody.wg.Wait()
	require.True(t, proto.Equal(beforeDrain, check()), "local custody processing never republishes retained BatchStats as fresh network diagnostics")
	_, err = managementClient.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	require.Len(t, check().Reports, 1, "current direct registration retirement clears its cell without clearing relay origins")
	require.NoError(t, direct.Send(batch))
	_, err = direct.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	fresh, err := data.NewDataServiceClient(directConn).StreamPackets(ctx)
	require.NoError(t, err)
	require.NoError(t, fresh.Send(batch))
	_, err = fresh.Recv()
	require.NoError(t, err)
	require.NotEqual(t, ownerEpoch, check().Reports[0].OwnerEpoch)
	require.NoError(t, fresh.CloseSend())
	require.NoError(t, relay.CloseSend())
	require.NoError(t, reliable.CloseSend())
	require.NoError(t, beat.CloseSend())
}

func TestPacketBatchReportNativeLocalHandoffUsesActualActivation(t *testing.T) {
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{processorFinitePCAP(t, false)}, ProcessorID: "tap-batch-report", BatchSize: 100, BatchTimeout: time.Hour, BufferSize: 8, BatchBuffer: 1})
	p, err := newTestProcessor(t, Config{ProcessorID: "tap-batch-report", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	p.SetPacketSource(local)
	p.subscriberManager.Add("local-batch-report-observer")
	require.Empty(t, p.packetBatchReports().Reports)
	done := make(chan error, 1)
	go func() { done <- p.Start(t.Context()) }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("finite local handoff did not join")
	}
	reports := p.packetBatchReports()
	require.Len(t, reports.Reports, 1)
	report := reports.Reports[0]
	require.Equal(t, management.PacketBatchIngress_PACKET_BATCH_INGRESS_LOCAL, report.Ingress)
	require.Equal(t, local.SourceID(), report.PeerId)
	require.Equal(t, local.CurrentCaptureEpoch(), report.CaptureEpoch)
	require.Equal(t, local.CaptureActivationEpoch(), report.CaptureEpoch)
	require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, report.Replay)
	require.NotNil(t, report.Stats)
	require.Equal(t, proto.Uint64(0), report.Stats.ShutdownDiscardedPacketProducts)
	require.Nil(t, report.Stats.ManagerRetirementDiscardedPacketProducts)
	require.Nil(t, report.Stats.ForwardingRepresentationRefusedPacketProducts)
	require.Nil(t, report.Stats.BestEffortNoStreamPacketProducts)
	require.Nil(t, report.Stats.BestEffortEncodingErrorPacketProducts)
	require.Nil(t, report.Stats.BestEffortDiskWriteFailedPacketProducts)
	require.Nil(t, report.Stats.BestEffortDiskCapacityRefusedPacketProducts)
	require.Nil(t, report.Stats.DnsAnalysisLostOriginalRecords)
	require.Nil(t, report.Stats.PacketAnalysisLostOriginalRecords)
	require.Nil(t, report.Stats.BestEffortDiskReplayDiscardedPacketProducts)
	require.Equal(t, proto.Uint64(0), report.Stats.ForwardingPayloadRefusedPacketProducts)
	require.Equal(t, proto.Uint64(0), report.Stats.ForwardingMetadataRefusedPacketProducts)
	require.Nil(t, report.Stats.BestEffortDiskReplayDiscardedUnknownRecords)
	nativeStats := p.SynthesizeVirtualHunter().Stats
	require.Nil(t, nativeStats.BestEffortNoStreamPacketProducts)
	require.Nil(t, nativeStats.BestEffortEncodingErrorPacketProducts)
	require.Nil(t, nativeStats.BestEffortDiskWriteFailedPacketProducts)
	require.Nil(t, nativeStats.BestEffortDiskCapacityRefusedPacketProducts)
	require.Nil(t, nativeStats.DnsAnalysisLostOriginalRecords)
	require.Nil(t, nativeStats.PacketAnalysisLostOriginalRecords)
	require.Nil(t, nativeStats.BestEffortDiskReplayDiscardedPacketProducts)
	require.Equal(t, proto.Uint64(0), nativeStats.ForwardingPayloadRefusedPacketProducts)
	require.Equal(t, proto.Uint64(0), nativeStats.ForwardingMetadataRefusedPacketProducts)
	require.Nil(t, nativeStats.BestEffortDiskReplayDiscardedUnknownRecords)
	require.EqualValues(t, 3, report.Stats.TotalCaptured)
	report.Stats.TotalCaptured = 999
	require.EqualValues(t, 3, p.packetBatchReports().Reports[0].Stats.TotalCaptured)
	response, err := p.GetHunterStatus(context.Background(), &management.StatusRequest{})
	require.NoError(t, err)
	topology, err := p.GetTopology(context.Background(), &management.TopologyRequest{})
	require.NoError(t, err)
	require.True(t, proto.Equal(response.ProcessorStats.PacketBatchReports, topology.Processor.PacketBatchReports))
	// Live native batches retain their legacy empty header. Physical envelope
	// provenance, rather than a fabricated batch epoch, fences their activation.
	physical, err := observationscope.New(observationscope.Facts{CaptureEpoch: local.CaptureActivationEpoch()})
	require.NoError(t, err)
	legacy := &source.PacketBatch{SourceID: local.SourceID(), Sequence: 71, Stats: &data.BatchStats{TotalCaptured: 71}, Envelopes: []*pipeline.PacketEnvelope{{Source: pipeline.SourceProvenance{ObservationScope: physical}}}}
	p.recordLocalPacketBatchReport(local, legacy, time.Now())
	legacyReport := p.packetBatchReports().Reports[0]
	require.Empty(t, legacyReport.CaptureEpoch, "diagnostics preserve the actual legacy header")
	require.EqualValues(t, 71, legacyReport.BatchSequence)
	require.Equal(t, report.OwnerEpoch, legacyReport.OwnerEpoch)
	for _, rejected := range []*source.PacketBatch{
		{SourceID: local.SourceID(), Sequence: 72, Stats: &data.BatchStats{TotalCaptured: 72}},
		{SourceID: local.SourceID(), Sequence: 73, Envelopes: []*pipeline.PacketEnvelope{{}}},
		{SourceID: local.SourceID(), Sequence: 74, Envelopes: []*pipeline.PacketEnvelope{{Source: pipeline.SourceProvenance{CaptureEpoch: "other-activation", ObservationScope: physical}}}},
	} {
		p.recordLocalPacketBatchReport(local, rejected, time.Now())
		require.True(t, proto.Equal(legacyReport, p.packetBatchReports().Reports[0]), "unproven or contradictory activation cannot replace the native report")
	}
	replacement := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "tap-batch-report"})
	p.SetPacketSource(replacement)
	require.Empty(t, p.packetBatchReports().Reports, "a new unactivated source cannot publish the previous physical activation")
}
