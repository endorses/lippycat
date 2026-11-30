//go:build processor || tap || all

package processor

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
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
}

func TestVirtualHunterDoesNotInventLocalQueueAvailabilityWithoutLocalSource(t *testing.T) {
	for _, packetSource := range []source.PacketSource{nil, source.NewGRPCSource(source.GRPCSourceConfig{})} {
		p := &Processor{packetSource: packetSource}
		require.Nil(t, p.SynthesizeVirtualHunter())
	}
}
