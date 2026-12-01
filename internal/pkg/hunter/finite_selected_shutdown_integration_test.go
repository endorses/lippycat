//go:build all

package hunter

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestFiniteSelectedShutdownBeforeStagingReachesProcessor(t *testing.T) {
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	receiver := startFailoverProcessor(t, processor.Config{
		ProcessorID: "receiver", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(t.TempDir(), "managed", "filters.yaml"),
		TLSEnabled: true, TLSClientAuth: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key,
	}, pair, roots)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	registration, err := receiver.client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	require.True(t, registration.Accepted)
	stream, err := receiver.client.Heartbeat(ctx)
	require.NoError(t, err)
	defer func() { require.NoError(t, stream.CloseSend()) }()

	q := make(chan *pipeline.PacketBatch, 1)
	h := &Hunter{
		ctx: ctx, config: Config{HunterID: "edge", BatchSize: 8}, statsCollector: stats.New(),
		captureManager: huntercapture.New(huntercapture.Config{}, ctx), forwardingPayloadPool: payloadbudget.New(1024),
		batchQueue: q, bestEffortReplay: &finiteBestEffortReplay{queue: forwarding.NewFiniteReplayQueue(q)},
	}
	h.filterManager = filtering.New("edge", h.captureManager, h)
	coordinator, err := huntershutdown.New(huntershutdown.Limits{DrainTimeout: time.Second, Timeout: 2 * time.Second}, manualclock.New())
	require.NoError(t, err)
	defer coordinator.Complete()
	h.shutdown.Store(&hunterShutdownState{coordinator: coordinator})
	producer, err := h.newFiniteBestEffortProducer()
	require.NoError(t, err)
	defer func() { require.NoError(t, producer.CloseForShutdown()) }()

	check := func(shutdown, retirement uint64) {
		t.Helper()
		snapshot := h.statsCollector.ToProto(0)
		require.NoError(t, stream.Send(&management.HunterHeartbeat{HunterId: "edge", HeartbeatGeneration: registration.HeartbeatGeneration, Status: management.HunterStatus_STATUS_STOPPING, Stats: snapshot}))
		_, err := stream.Recv()
		require.NoError(t, err)
		status, err := receiver.client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
		require.NoError(t, err)
		topology, err := receiver.client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		for _, hunters := range [][]*management.ConnectedHunter{status.Hunters, topology.Processor.Hunters} {
			require.Len(t, hunters, 1)
			projected, err := statusclient.HunterToJSON(hunters[0], false)
			require.NoError(t, err)
			var public statusclient.HunterJSON
			require.NoError(t, json.Unmarshal(projected, &public))
			require.Equal(t, snapshot.CounterEpoch, public.Stats.CounterEpoch)
			require.NotNil(t, public.Stats.ShutdownDiscardedPacketProducts)
			require.Equal(t, shutdown, *public.Stats.ShutdownDiscardedPacketProducts)
			require.Equal(t, proto.Uint64(0), public.Stats.CaptureQueueRetiredPacketProducts)
			require.Equal(t, proto.Uint64(0), public.Stats.ManagerRetirementDiscardedPacketProducts)
			require.Equal(t, proto.Uint64(retirement), public.Stats.RetirementDiscards)
			require.Equal(t, retirement, public.Stats.PacketsDropped)
			require.Zero(t, public.Stats.BatchChannelDrops)
		}
	}
	coordinator.Stop()
	require.False(t, producer.AddPacketToBatch(terminalFaultBatch().Packets[0]))
	check(0, 0)
	coordinator.Abort()
	product := terminalFaultBatch().Packets[0]
	released := 0
	product.ReleaseCaptureSelection = func() { released++ }
	require.ErrorIs(t, producer.PublishDetachedRetainedPacket(ctx, product, nil), forwarding.ErrCaptureProvenance)
	require.Equal(t, 1, released)
	check(1, 0)
	require.NoError(t, producer.CloseForShutdown())
	require.NoError(t, producer.CloseForShutdown())
	check(2, 1)
	require.Empty(t, q)
	require.Zero(t, h.forwardingPayloadPool.Snapshot().Bytes)
}

func TestFiniteSelectedDestinationRefusalReachesProcessor(t *testing.T) {
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	dir := t.TempDir()
	receiver := startFailoverProcessor(t, processor.Config{
		ProcessorID: "receiver", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"),
		TLSEnabled: true, TLSClientAuth: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key,
	}, pair, roots)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	registration, err := receiver.client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	require.True(t, registration.Accepted)
	stream, err := receiver.client.Heartbeat(ctx)
	require.NoError(t, err)
	defer func() { require.NoError(t, stream.CloseSend()) }()

	cfg := packetspool.Config{
		Directory: filepath.Join(dir, "raw"), SourceID: "edge",
		DestinationID: "receiver", AckScope: packetspool.Central, Protection: packetspool.Private,
	}
	require.NoError(t, packetspool.Initialize(cfg))
	spool, err := packetspool.Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	files := []string{"finite.pcap"}
	h := &Hunter{
		ctx: ctx, config: Config{HunterID: "edge", BatchSize: 8, PreserveFragmentOriginals: true, OfflineFiles: files},
		statsCollector: stats.New(), captureManager: huntercapture.New(huntercapture.Config{OfflineFiles: files}, ctx),
		packetSpool: spool, forwardingPayloadPool: payloadbudget.New(1024),
	}
	h.filterManager = filtering.New("edge", h.captureManager, h)
	h.statsCollector.EnableRawDestinationRefusalCounters()
	producer, err := h.newReliablePacketProducer()
	require.NoError(t, err)
	defer func() { require.NoError(t, producer.CloseForShutdown()) }()

	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	product := terminalFaultBatch().Packets[0]
	released := 0
	product.ReleaseCaptureSelection = func() { released++ }
	require.ErrorIs(t, producer.PublishDetachedRetainedPacket(ctx, product, nil), forwarding.ErrCaptureProvenance)
	require.Equal(t, 1, released)
	require.NoError(t, producer.ReliableFiniteProductionError())
	require.NoError(t, producer.CloseForShutdown())
	require.Zero(t, spool.Status().LastSequence)
	require.Zero(t, spool.Status().PendingRecords)
	require.Zero(t, h.forwardingPayloadPool.Snapshot().Bytes)

	snapshot := h.statsCollector.ToProto(0)
	require.NoError(t, stream.Send(&management.HunterHeartbeat{HunterId: "edge", HeartbeatGeneration: registration.HeartbeatGeneration, Stats: snapshot}))
	_, err = stream.Recv()
	require.NoError(t, err)
	status, err := receiver.client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
	require.NoError(t, err)
	topology, err := receiver.client.GetTopology(ctx, &management.TopologyRequest{})
	require.NoError(t, err)
	for _, hunters := range [][]*management.ConnectedHunter{status.Hunters, topology.Processor.Hunters} {
		require.Len(t, hunters, 1)
		projected, err := statusclient.HunterToJSON(hunters[0], false)
		require.NoError(t, err)
		var public statusclient.HunterJSON
		require.NoError(t, json.Unmarshal(projected, &public))
		require.Equal(t, snapshot.CounterEpoch, public.Stats.CounterEpoch)
		require.Equal(t, proto.Uint64(1), public.Stats.RawDestinationRefusedPacketProducts)
		require.Equal(t, proto.Uint64(0), public.Stats.CaptureQueueRetiredPacketProducts)
		require.Equal(t, proto.Uint64(0), public.Stats.ShutdownDiscardedPacketProducts)
		require.Zero(t, public.Stats.PacketsDropped)
	}
}
