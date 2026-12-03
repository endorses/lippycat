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
	"github.com/endorses/lippycat/internal/pkg/capture"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestFiniteBestEffortHTTPPublishesCompletedOriginalsInOrder(t *testing.T) {
	input := filepath.Join(t.TempDir(), "http.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	var originals []capture.PacketInfo
	sequence := uint32(100)
	for _, segment := range []string{"GET /split HTTP/1.1\r\nHo", "st: example.test\r\n", "\r\n"} {
		original := httpIngressOriginal(t, sequence, segment)
		originals = append(originals, original)
		sequence += uint32(len(segment))
		require.NoError(t, writer.WritePacket(original.Packet.Metadata().CaptureInfo, original.Packet.Data()))
	}
	require.NoError(t, file.Close())
	_, certificate, key, _ := rawIntegrationCertificate(t)
	streamConfig := httpcapture.DefaultHTTPStreamFactoryConfig()
	streamConfig.MaxHeaderBytes = 1024
	framing, err := httpcapture.HunterFramingReservation(streamConfig)
	require.NoError(t, err)
	nativeConfig := httpcapture.HTTPHunterProcessorConfig{Stream: streamConfig, FramingBytes: framing, Buffer: httpcapture.HunterBufferConfig{MaxBytes: 16 << 20, MaxPackets: 16, MaxSessions: 2, MaxContentBytes: 16 << 20, MaxBodySize: 65536}}
	h, err := New(Config{HunterID: "finite-http", ProcessorAddr: "127.0.0.1:55555", OfflineFiles: []string{input},
		TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, NoFilterPolicy: "deny",
		SupportedFilterTypes: protocolcatalog.MustLookup("http").SupportedFilterTypes,
		BatchSize:            10, BatchTimeout: time.Hour, BatchQueueSize: 1, BufferSize: 2, ForwardingPayloadBytes: 520 + finiteMessageProofBytes("selected-host"),
		HTTPPacketProcessorFactory: func(ctx context.Context, h *Hunter) (*httpcapture.HTTPPacketProcessor, error) {
			return httpcapture.NewHTTPPacketProcessor(ctx, h, httpcapture.NewContentFilter(httpcapture.ContentFilterConfig{HostPatterns: []string{"example.test"}}), nativeConfig)
		}})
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
	require.NoError(t, filter.SetHTTPSelectionEnabled(true))
	h.filterManager.SetApplicationFilterUpdater(filter)
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{{Id: "selected-host", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "example.test", Enabled: true}}))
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
	require.Positive(t, h.ownedHTTPProcessor.GetBufferStats().RetainedPackets)
	select {
	case <-producer.ProductionDone():
		t.Fatal("selected HTTP originals remained blocked by the paused route")
	default:
	}
	sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
	require.NoError(t, h.captureManager.Completion().Wait(ctx))
	select {
	case <-producer.ProductionDone():
	case <-ctx.Done():
		t.Fatal("HTTP producer did not join after the route resumed")
	}
	require.NoError(t, producer.FreezeFinitePass(ctx))
	require.NoError(t, sender.FinishReplayDelivery(ctx))
	require.Len(t, stream.batches, len(originals))
	for i, original := range originals {
		batch := <-stream.batches
		require.EqualValues(t, i+1, batch.GetSequence())
		require.Len(t, batch.Packets, 1)
		packet := batch.Packets[0]
		facts, err := packetwire.ValidateOfflinePacketProvenance(packet)
		require.NoError(t, err)
		require.EqualValues(t, i, facts.Packet.PhysicalOrdinal)
		require.Equal(t, original.Packet.Data(), packet.GetData())
		require.Equal(t, []string{"selected-host"}, packet.GetMatchedFilterIds())
		require.Equal(t, "example.test", packet.GetMetadata().GetHttp().GetHost())
		require.Equal(t, "/split", packet.GetMetadata().GetHttp().GetPath())
	}
	require.Zero(t, h.ownedHTTPProcessor.GetBufferStats().RetainedBytes)
	require.Zero(t, h.GetStatsCollector().GetDropped())
	require.Zero(t, h.ForwardingPayloadSnapshot().Bytes)
}
