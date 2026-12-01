//go:build processor || tap || all

package processor

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type localQueueCaptureInterface struct {
	path   string
	mu     sync.Mutex
	handle *pcap.Handle
}

func (*localQueueCaptureInterface) Name() string                  { return "queue-capture" }
func (*localQueueCaptureInterface) IsOffline() bool               { return true }
func (f *localQueueCaptureInterface) SetCaptureFileHandle() error { return f.SetHandle() }

func (i *localQueueCaptureInterface) SetHandle() error {
	handle, err := pcap.OpenOffline(i.path)
	i.mu.Lock()
	i.handle = handle
	i.mu.Unlock()
	return err
}
func (i *localQueueCaptureInterface) Handle() (*pcap.Handle, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.handle, nil
}

func TestVirtualHunterProjectsActualLocalQueueRefusals(t *testing.T) {
	path := processorFinitePCAP(t, false) // Three original packet records.
	local := source.NewLocalSource(source.LocalSourceConfig{
		ProcessorID: "tap-queue", BatchSize: 1, BatchBuffer: 1, BufferSize: 8, ForwardingPayloadBytes: 4096,
		CaptureInterfaces: func() []pcaptypes.PcapInterface {
			// Keep the live LocalSource publication policy, with a deterministic
			// finite reader that permits all records to drain at EOF.
			return []pcaptypes.PcapInterface{&localQueueCaptureInterface{path: path}}
		},
	})
	p := &Processor{packetSource: local, config: Config{ProcessorID: "tap-queue"}, sessionOutputManager: newSessionOutputManager(nil, nil)}
	before := p.SynthesizeVirtualHunter()
	require.NotNil(t, before)
	require.NotNil(t, before.Stats.BatchQueueRefusedPacketProducts)
	require.Zero(t, before.Stats.GetBatchQueueRefusedPacketProducts())

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- local.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Error("local capture did not join after cancellation")
		}
	})
	// No processor consumer is running: the first product occupies the only
	// slot, and both following products encounter the real full-queue branch.
	require.Eventually(t, func() bool { return local.Stats().BatchQueueRefusedPacketProducts == 2 }, 5*time.Second, time.Millisecond)
	after := p.SynthesizeVirtualHunter()
	require.NotNil(t, after.Stats.BatchQueueRefusedPacketProducts)
	require.EqualValues(t, 2, after.Stats.GetBatchQueueRefusedPacketProducts())
	require.EqualValues(t, 2, after.Stats.BatchChannelDrops)
	require.EqualValues(t, 2, after.Stats.PacketsDropped, "the subset is not added to the compatibility aggregate twice")
	require.Zero(t, before.Stats.GetBatchQueueRefusedPacketProducts(), "published status is detached from subsequent updates")
	// Publish a retained, selected original that individually exceeds the pool.
	// Original losses are reported by the native parser, independently of this
	// collector's stage and the two earlier queue-slot refusals.
	frame := enrichmentScopeBatch(t, make([]byte, 8192), time.Now(), time.Now(), "test").Envelopes[0]
	info := captureadapter.ToPacketInfo(frame)
	info.SourcePath = ""
	releases := 0
	err := local.PublishRetainedPacket(info, nil, func(*pipeline.PacketEnvelope) bool { return true }, func() { releases++ })
	require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
	require.Equal(t, 1, releases)
	now := p.SynthesizeVirtualHunter().Stats
	require.NotNil(t, now.ForwardingPayloadRefusedPacketProducts)
	require.EqualValues(t, 1, now.GetForwardingPayloadRefusedPacketProducts())
	require.EqualValues(t, 2, now.GetBatchQueueRefusedPacketProducts())
	require.EqualValues(t, 2, now.BatchChannelDrops)
	require.NotNil(t, before.Stats.ForwardingPayloadRefusedPacketProducts)
	require.Zero(t, before.Stats.GetForwardingPayloadRefusedPacketProducts())

	require.NotNil(t, before.Stats.ForwardingMetadataRefusedPacketProducts)
	err = local.PublishRetainedPacket(info, &data.PacketMetadata{Info: strings.Repeat("x", 8192)}, func(*pipeline.PacketEnvelope) bool { return true }, func() { releases++ })
	require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
	require.Equal(t, 2, releases)
	now = p.SynthesizeVirtualHunter().Stats
	require.EqualValues(t, 1, now.GetForwardingMetadataRefusedPacketProducts())
	require.EqualValues(t, 1, now.GetForwardingPayloadRefusedPacketProducts())
	require.EqualValues(t, 2, now.BatchChannelDrops)
	require.Zero(t, before.Stats.GetForwardingMetadataRefusedPacketProducts())

	invalid := &data.PacketMetadata{Info: string([]byte{0xff})}
	err = local.PublishRetainedPacket(info, invalid, func(*pipeline.PacketEnvelope) bool { return true }, func() { releases++ })
	require.ErrorIs(t, err, grpcadapter.ErrMetadataEncoding)
	require.Equal(t, 3, releases)
	now = p.SynthesizeVirtualHunter().Stats
	require.Equal(t, proto.Uint64(1), now.ForwardingMetadataEncodingErrorPacketProducts)
	require.Equal(t, proto.Uint64(0), before.Stats.ForwardingMetadataEncodingErrorPacketProducts)
	require.Equal(t, proto.Uint64(1), now.ForwardingMetadataRefusedPacketProducts)
	require.EqualValues(t, 2, now.BatchChannelDrops)
}

func TestVirtualHunterDoesNotInventLocalQueueAvailabilityWithoutLocalSource(t *testing.T) {
	for _, packetSource := range []source.PacketSource{nil, source.NewGRPCSource(source.GRPCSourceConfig{})} {
		p := &Processor{packetSource: packetSource}
		require.Nil(t, p.SynthesizeVirtualHunter())
	}
}

type nativePrequeueTestOwner func(capture.PacketInfo) bool

func (o nativePrequeueTestOwner) ProcessPacket(info capture.PacketInfo) bool { return o(info) }
func (nativePrequeueTestOwner) FinishCapture(context.Context) error          { return nil }

func TestVirtualHunterReportsNativeInitialRefusalsInCaptureAndBatch(t *testing.T) {
	path := processorFinitePCAP(t, false)
	local := source.NewLocalSource(source.LocalSourceConfig{
		ProcessorID: "tap-prequeue", OfflineFiles: []string{path}, BatchSize: 1, BatchBuffer: 1, BufferSize: 8,
	})
	p := &Processor{packetSource: local, config: Config{ProcessorID: "tap-prequeue"}, sessionOutputManager: newSessionOutputManager(nil, nil)}
	before := p.SynthesizeVirtualHunter()
	require.Nil(t, before.Stats.PrequeueBoundaryRefusedPacketProducts)
	var released atomic.Uint32
	var attempts []error
	require.NoError(t, local.SetNativePacketProcessor(nativePrequeueTestOwner(func(info capture.PacketInfo) bool {
		admit := len(attempts) >= 2
		err := local.PublishRetainedPacket(info, nil, func(*pipeline.PacketEnvelope) bool { return admit }, func() { released.Add(1) })
		attempts = append(attempts, err)
		return false
	})))
	zero := p.SynthesizeVirtualHunter()
	require.Equal(t, proto.Uint64(0), zero.Stats.PrequeueBoundaryRefusedPacketProducts)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, local.Start(ctx))
	require.Len(t, attempts, 3)
	require.ErrorIs(t, attempts[0], source.ErrRetainedSelectionRejected)
	require.ErrorIs(t, attempts[1], source.ErrRetainedSelectionRejected)
	require.NoError(t, attempts[2])
	require.EqualValues(t, 2, released.Load())
	batch, open := <-local.Batches()
	require.True(t, open)
	wire, err := batch.ToProtoBatchE()
	require.NoError(t, err)
	batch.RunAfterProcess()
	require.EqualValues(t, 3, released.Load())

	after := p.SynthesizeVirtualHunter()
	require.Equal(t, before.Stats.CounterEpoch, after.Stats.CounterEpoch)
	require.Equal(t, after.Stats.CounterEpoch, wire.Stats.CounterEpoch)
	require.Equal(t, proto.Uint64(2), after.Stats.PrequeueBoundaryRefusedPacketProducts)
	require.Equal(t, after.Stats.PrequeueBoundaryRefusedPacketProducts, wire.Stats.PrequeueBoundaryRefusedPacketProducts)
	require.Equal(t, proto.Uint64(0), zero.Stats.PrequeueBoundaryRefusedPacketProducts)
	require.Zero(t, after.Stats.PacketsDropped)
	require.Zero(t, wire.Stats.Dropped)
	body, err := statusclient.HunterToJSON(after, false)
	require.NoError(t, err)
	require.Contains(t, string(body), `"prequeue_boundary_refused_packet_products":2`)
}

func TestVirtualHunterReportsNativeOriginalConversionInCaptureAndBatch(t *testing.T) {
	local := source.NewLocalSource(source.LocalSourceConfig{
		ProcessorID: "tap-conversion", OfflineFiles: []string{processorFinitePCAP(t, false)},
		BatchSize: 1, BatchBuffer: 8, BufferSize: 8,
	})
	p := &Processor{packetSource: local, config: Config{ProcessorID: "tap-conversion"}, sessionOutputManager: newSessionOutputManager(nil, nil)}
	before := p.SynthesizeVirtualHunter().Stats
	require.Equal(t, proto.Uint64(0), before.NativeOriginalConversionFailedAttempts)

	var failures []error
	var released int
	require.NoError(t, local.SetNativePacketProcessor(nativePrequeueTestOwner(func(info capture.PacketInfo) bool {
		if len(failures) == 0 {
			inconsistent := info
			inconsistent.LinkType = 0 // The stamped Ethernet record cannot yield this view.
			failures = append(failures, local.PublishRetainedPacket(inconsistent, nil, func(*pipeline.PacketEnvelope) bool {
				t.Error("unverified original reached selection")
				return true
			}, func() { released++ }))
		}
		return true
	})))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, local.Start(ctx))
	require.Len(t, failures, 1)
	require.ErrorContains(t, failures[0], "analysis view differs")
	require.Equal(t, 1, released)
	batch, open := <-local.Batches()
	require.True(t, open)
	wire, err := batch.ToProtoBatchE()
	require.NoError(t, err)
	batch.RunAfterProcess()

	after := p.SynthesizeVirtualHunter()
	require.Equal(t, before.CounterEpoch, after.Stats.CounterEpoch)
	require.Equal(t, after.Stats.CounterEpoch, wire.Stats.CounterEpoch)
	require.Nil(t, after.Stats.CaptureQueueDestinationRefusedPacketProducts)
	require.Nil(t, after.Stats.CaptureQueueShutdownRefusedPacketProducts)
	require.Nil(t, wire.Stats.CaptureQueueDestinationRefusedPacketProducts)
	require.Nil(t, wire.Stats.CaptureQueueShutdownRefusedPacketProducts)
	require.Equal(t, proto.Uint64(1), after.Stats.NativeOriginalConversionFailedAttempts)
	require.Equal(t, after.Stats.NativeOriginalConversionFailedAttempts, wire.Stats.NativeOriginalConversionFailedAttempts)
	require.Equal(t, proto.Uint64(0), before.NativeOriginalConversionFailedAttempts)
	require.Zero(t, after.Stats.PacketsDropped)
	require.Zero(t, wire.Stats.Dropped)
	body, err := statusclient.HunterToJSON(after, false)
	require.NoError(t, err)
	require.Contains(t, string(body), `"native_original_conversion_failed_attempts":1`)
}
