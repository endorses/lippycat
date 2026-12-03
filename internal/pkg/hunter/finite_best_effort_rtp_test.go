//go:build all

package hunter

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type finiteRTPTestProcessor struct{ *voip.VoIPPacketProcessor }

func (p finiteRTPTestProcessor) SetFinitePublication(enabled bool) {
	p.SetFiniteRTPPublication(enabled)
}

func (p finiteRTPTestProcessor) DrainFinitePublication(ctx context.Context) {
	p.DrainFiniteRTPPublication(ctx)
}

func TestFiniteBestEffortImmediateRTPPreservesOriginalsUnderPause(t *testing.T) {
	const records = 8
	input := filepath.Join(t.TempDir(), "media.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
	originals := make([]gopacket.Packet, records)
	for i := range originals {
		payload := []byte{0x80, 0x08, 0, 0, 0, 0, 0, 0, 0x12, 0x34, 0x56, 0x78, 1, 2, 3, 4}
		binary.BigEndian.PutUint16(payload[2:], uint16(i+1))
		binary.BigEndian.PutUint32(payload[4:], uint32(160*i))
		packet := serializeMediaBatchPacket(t, 12000, 22000, payload)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{
			Timestamp: time.Unix(100, int64(i+1)), CaptureLength: len(packet.Data()), Length: len(packet.Data()),
		}
		require.NoError(t, writer.WritePacket(packet.Metadata().CaptureInfo, packet.Data()))
		originals[i] = packet
	}
	require.NoError(t, file.Close())
	_, certificate, key, _ := rawIntegrationCertificate(t)
	proofBytes := (&pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet{"media-ip": {1}}}).RetainedBytes()
	h, err := New(Config{HunterID: "finite-rtp", ProcessorAddr: "127.0.0.1:55555", OfflineFiles: []string{input},
		TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key,
		VoIPMode: true, NoFilterPolicy: "deny", SupportedFilterTypes: protocolcatalog.MustLookup("voip").SupportedFilterTypes,
		BatchSize: 10, BatchTimeout: time.Hour, BatchQueueSize: 1, BufferSize: 2, ForwardingPayloadBytes: 256 + proofBytes + 2*uint64(unsafe.Sizeof(""))})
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
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{{Id: "media-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true}}))
	var processor finiteRTPTestProcessor
	require.NoError(t, h.ConfigureCaptureProtocolPass(ctx, func(ctx context.Context, h *Hunter) (CaptureProtocolPass, error) {
		config := voip.DefaultConfig()
		clock := observationclock.NewReplay()
		tracker := voip.NewCallTrackerWithConfig(config)
		buffer := voip.NewBufferManagerWithObservationClock(time.Minute, records, clock)
		processor = finiteRTPTestProcessor{voip.NewVoIPPacketProcessorWithContext(ctx, tracker, h, buffer)}
		return CaptureProtocolPass{Processor: processor, Close: func() error {
			processor.Close()
			buffer.Close()
			tracker.Shutdown()
			return nil
		}}, nil
	}))
	h.captureManager.SetOriginalRecordHandler(h.statsCollector.IncrementCaptured)
	require.NoError(t, h.captureManager.PrepareBuffer())
	require.NoError(t, h.startPacketProducer())
	producer := h.packetProducerForCallback()
	stream := &filePassSender{batches: make(chan *data.PacketBatch, records), finished: make(chan struct{})}
	sender, err := h.CreateForwardingManagerChecked(ctx, stream)
	require.NoError(t, err)
	t.Cleanup(func() { cancel(); sender.Wait(); require.NoError(t, sender.Close()) })
	sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
	sender.ReleaseAdmission()
	require.NoError(t, h.startCaptureAfterPolicy())
	require.Eventually(t, func() bool { return len(h.batchQueue) == 1 && processor.RetainsFiniteInput() }, time.Second, time.Millisecond)
	require.False(t, h.bestEffortReplay.queue.Incomplete())
	require.Empty(t, stream.batches)
	select {
	case <-producer.ProductionDone():
		t.Fatal("RTP producer completed before forwarding capacity became available")
	default:
	}

	sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
	require.NoError(t, h.captureManager.Completion().Wait(ctx))
	select {
	case <-producer.ProductionDone():
	case <-ctx.Done():
		t.Fatal("RTP producer did not join after the route resumed")
	}
	require.NoError(t, producer.FreezeFinitePass(ctx))
	require.NoError(t, sender.FinishReplayDelivery(ctx))
	require.Greater(t, len(stream.batches), 1)
	ordinal := uint64(0)
	for len(stream.batches) != 0 {
		for _, packet := range (<-stream.batches).GetPackets() {
			facts, err := packetwire.ValidateOfflinePacketProvenance(packet)
			require.NoError(t, err)
			require.Equal(t, ordinal, facts.Packet.PhysicalOrdinal)
			require.Less(t, ordinal, uint64(records))
			require.Equal(t, originals[ordinal].Data(), packet.GetData())
			require.Equal(t, []string{"media-ip"}, packet.GetDirectMatchedFilterIds())
			require.Empty(t, packet.GetInheritedMatchedFilterIds())
			metadata := packet.GetMetadata().GetRtp()
			require.EqualValues(t, ordinal+1, metadata.GetSequence())
			require.EqualValues(t, 160*ordinal, metadata.GetTimestamp())
			require.EqualValues(t, 0x12345678, metadata.GetSsrc())
			ordinal++
		}
	}
	require.EqualValues(t, records, ordinal)
	require.Zero(t, h.GetStatsCollector().GetDropped())
	require.Zero(t, h.ForwardingPayloadSnapshot().Bytes)
	require.False(t, processor.RetainsFiniteInput())
}
