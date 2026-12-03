//go:build all

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

// These paused publication fixtures leave capacity for one completed message.
// Its contribution has an empty direct set and one inherited rule.
func finiteMessageProofBytes(id string) uint64 {
	return (&pipeline.LocalSelectionProof{
		Direct: pipeline.SelectionTokenSet{},
		Owners: []pipeline.SelectionTokenSet{{id: {1}}},
	}).RetainedBytes()
}

func TestFiniteBestEffortNativeDNSDetachesOrderedPublication(t *testing.T) {
	const domain = "selected.example.test"
	frame := nativeDNSFrame(t, domain)
	originals := nativeDNSOriginals(t, frame, frame, frame, frame, frame, frame, frame)
	input := filepath.Join(t.TempDir(), "dns.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for _, original := range originals {
		require.NoError(t, writer.WritePacket(original.Packet.Metadata().CaptureInfo, original.Packet.Data()))
	}
	require.NoError(t, file.Close())
	_, certificate, key, _ := rawIntegrationCertificate(t)
	h, err := New(Config{HunterID: "finite-dns", ProcessorAddr: "127.0.0.1:55555", OfflineFiles: []string{input},
		TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, NoFilterPolicy: "deny",
		SupportedFilterTypes: protocolcatalog.MustLookup("dns").SupportedFilterTypes,
		BatchSize:            10, BatchTimeout: time.Hour, BatchQueueSize: 1, BufferSize: 2, ForwardingPayloadBytes: 640 + finiteMessageProofBytes("selected-domain")})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	h.ctx, h.cancel = ctx, cancel
	t.Cleanup(func() {
		cancel()
		h.captureManager.Stop()
		h.wg.Wait()
		require.NoError(t, h.Close())
		if h.applicationFilter != nil {
			h.applicationFilter.Close()
		}
	})
	filter, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	h.applicationFilter = filter
	require.NoError(t, filter.SetSourceID(h.config.HunterID))
	filter.SetNoFilterPolicy(NoFilterPolicy(h.config.NoFilterPolicy))
	h.filterManager.SetApplicationFilterUpdater(filter)
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{dnsNativeRule("selected-domain", domain)}))
	var native *dnscapture.PacketProcessor
	require.NoError(t, h.ConfigureCaptureProtocolPass(ctx, func(ctx context.Context, h *Hunter) (CaptureProtocolPass, error) {
		processor, err := dnscapture.NewPacketProcessor(ctx, h, dnscapture.PacketProcessorConfig{
			Ports: []uint16{53}, MaxBytes: 1 << 20, MaxSessions: 4, MaxAge: 30 * time.Second, ObservationClock: observationclock.NewReplay(),
		})
		if err != nil {
			return CaptureProtocolPass{}, err
		}
		native = processor
		return CaptureProtocolPass{Processor: native, Close: func() error { native.Close(); return nil }}, nil
	}))
	h.captureManager.SetOriginalRecordHandler(h.statsCollector.IncrementCaptured)
	require.NoError(t, h.captureManager.PrepareBuffer())
	require.NoError(t, h.startPacketProducer())
	producer := h.packetProducerForCallback()
	require.NotNil(t, producer)
	stream := &filePassSender{batches: make(chan *data.PacketBatch, len(originals)), finished: make(chan struct{})}
	sender, err := h.CreateForwardingManagerChecked(ctx, stream)
	require.NoError(t, err)
	t.Cleanup(func() { cancel(); sender.Wait(); require.NoError(t, sender.Close()) })
	sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
	sender.ReleaseAdmission()
	require.NoError(t, h.startCaptureAfterPolicy())
	require.Eventually(t, func() bool { return len(h.batchQueue) == 1 }, time.Second, time.Millisecond)
	require.Empty(t, stream.batches)
	require.False(t, h.bestEffortReplay.queue.Incomplete())
	select {
	case <-producer.ProductionDone():
		t.Fatal("native DNS production completed before the paused sender released capacity")
	default:
	}
	require.Eventually(t, func() bool { return native.Stats().RetainedPackets > 0 }, time.Second, time.Millisecond,
		"the native owner retains the next selection while capacity is full")
	require.Zero(t, native.Stats().LostPackets)

	sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
	require.NoError(t, h.captureManager.Completion().Wait(ctx))
	select {
	case <-producer.ProductionDone():
	case <-ctx.Done():
		t.Fatal("DNS producer did not join after the route resumed")
	}
	require.NoError(t, producer.FreezeFinitePass(ctx))
	require.NoError(t, sender.FinishReplayDelivery(ctx))
	require.Greater(t, len(stream.batches), 1)
	var ordinal uint64 = 1
	for len(stream.batches) != 0 {
		for _, packet := range (<-stream.batches).Packets {
			facts, err := packetwire.ValidateOfflinePacketProvenance(packet)
			require.NoError(t, err)
			require.Equal(t, ordinal, facts.Packet.PhysicalOrdinal)
			require.Less(t, ordinal, uint64(len(originals)))
			require.Equal(t, originals[ordinal].Packet.Data(), packet.Data)
			require.Equal(t, []string{"selected-domain"}, packet.GetMatchedFilterIds())
			metadata := packet.GetMetadata().GetDns()
			require.EqualValues(t, 71, metadata.GetTransactionId())
			require.EqualValues(t, 1, metadata.GetQuestionCount())
			require.Equal(t, domain, metadata.GetQueryName())
			ordinal++
		}
	}
	require.Equal(t, uint64(len(originals)), ordinal)
	require.Zero(t, h.GetStatsCollector().GetDropped())
	require.Zero(t, h.ForwardingPayloadSnapshot().Bytes)
	stats := native.Stats()
	require.Equal(t, ordinal-1, stats.ForwardedPackets)
	require.Zero(t, stats.RetainedBytes)
	require.Zero(t, stats.RetainedPackets)
}
