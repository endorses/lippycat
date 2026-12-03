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
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestFiniteBestEffortNativeMailDetachesOrderedPublication(t *testing.T) {
	originals := finiteSMTPOriginals(t, true)
	input := filepath.Join(t.TempDir(), "smtp.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for _, original := range originals {
		require.NoError(t, writer.WritePacket(original.Packet.Metadata().CaptureInfo, original.Packet.Data()))
	}
	require.NoError(t, file.Close())
	_, certificate, key, _ := rawIntegrationCertificate(t)
	h, err := New(Config{HunterID: "finite-mail", ProcessorAddr: "127.0.0.1:55555", OfflineFiles: []string{input},
		TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, NoFilterPolicy: "deny",
		SupportedFilterTypes: protocolcatalog.MustLookup("email").SupportedFilterTypes,
		BatchSize:            10, BatchTimeout: time.Hour, BatchQueueSize: 1, BufferSize: 2, ForwardingPayloadBytes: 640 + finiteMessageProofBytes("selected-subject")})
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
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{{Id: "selected-subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected-a", Enabled: true}}))
	var native *email.EmailPacketProcessor
	require.NoError(t, h.ConfigureCaptureProtocolPass(ctx, func(ctx context.Context, h *Hunter) (CaptureProtocolPass, error) {
		processor, err := email.NewEmailPacketProcessorChecked(ctx, h, nil, email.SMTPStreamFactoryConfig{})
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
	require.NoError(t, h.captureManager.Completion().Wait(ctx))
	require.Eventually(t, func() bool { return len(h.batchQueue) == 1 }, time.Second, time.Millisecond)
	require.Empty(t, stream.batches)
	require.False(t, h.bestEffortReplay.queue.Incomplete())
	select {
	case <-producer.ProductionDone():
		t.Fatal("native output completed before the paused sender released capacity")
	default:
	}
	sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
	select {
	case <-producer.ProductionDone():
	case <-ctx.Done():
		t.Fatal("mail producer did not join after the route resumed")
	}
	require.NoError(t, producer.FreezeFinitePass(ctx))
	require.NoError(t, sender.FinishReplayDelivery(ctx))
	require.Greater(t, len(stream.batches), 1)
	var ordinals []uint64
	var completed int
	for len(stream.batches) != 0 {
		for _, packet := range (<-stream.batches).Packets {
			facts, err := packetwire.ValidateOfflinePacketProvenance(packet)
			require.NoError(t, err)
			ordinal := facts.Packet.PhysicalOrdinal
			ordinals = append(ordinals, ordinal)
			require.Less(t, ordinal, uint64(len(originals)))
			require.Equal(t, originals[ordinal].Packet.Data(), packet.Data)
			require.Contains(t, packet.GetMatchedFilterIds(), "selected-subject")
			if metadata := packet.GetMetadata().GetEmail(); metadata != nil {
				require.Equal(t, "selected-a", metadata.GetSubject())
				completed++
			}
		}
	}
	require.Equal(t, []uint64{3, 4, 5}, ordinals)
	require.Positive(t, completed)
	require.Zero(t, h.GetStatsCollector().GetDropped())
	require.Zero(t, h.ForwardingPayloadSnapshot().Bytes)
	require.Zero(t, native.GetBufferStats().ActiveBuffers)
}
