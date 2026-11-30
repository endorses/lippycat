//go:build all

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestTLSFinitePublicationDrainsSelectedFileOriginalsAfterResume(t *testing.T) {
	hello := selectorECHHello("selected.test")
	cut := len(hello) / 2
	originals := nativeTLSOriginals(t, hello[:cut], hello[cut:])
	input := filepath.Join(t.TempDir(), "tls.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for _, info := range originals {
		require.NoError(t, writer.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
	}
	require.NoError(t, file.Close())

	_, certificate, key, _ := rawIntegrationCertificate(t)
	h, err := New(Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:55555", OfflineFiles: []string{input},
		TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, NoFilterPolicy: "deny",
		BatchSize: 1, BatchTimeout: time.Hour, BatchQueueSize: 1, BufferSize: 2})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	h.ctx, h.cancel = ctx, cancel
	var af *ApplicationFilter
	var native *tlscapture.PacketProcessor
	t.Cleanup(func() {
		cancel()
		h.captureManager.Stop()
		h.wg.Wait()
		if native != nil {
			native.Close()
		}
		require.NoError(t, h.Close())
		if af != nil {
			af.Close()
		}
	})
	af, err = NewApplicationFilter(nil)
	require.NoError(t, err)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{nativeTLSRule("test-sni", "selected.test")}))
	h.applicationFilter = af
	native, err = tlscapture.NewPacketProcessor(ctx, h, tlscapture.PacketProcessorConfig{MaxBytes: 8 << 20, MaxSessions: 8, MaxApplicationBytes: 64 << 10, Ports: []uint16{18443}, MaxAge: time.Minute})
	require.NoError(t, err)
	h.SetPacketProcessor(native)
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
	require.Eventually(t, func() bool {
		holdings, _ := h.statsCollector.HoldingRegistry().Snapshot()
		return len(h.batchQueue) == 1 && slices.ContainsFunc(holdings, func(holding *packetqueuetelemetry.Holding) bool {
			return holding.Kind == data.PacketHoldingKind_PACKET_HOLDING_KIND_STAGING && holding.Available && holding.PacketProducts == 1
		})
	}, time.Second, time.Millisecond)
	require.EqualValues(t, 1, native.Stats().ForwardedPackets)
	require.Empty(t, stream.batches)
	require.False(t, h.bestEffortReplay.queue.Incomplete())
	select {
	case <-producer.ProductionDone():
		t.Fatal("TLS producer sealed while the selected second original still waited for queue capacity")
	default:
	}

	sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
	require.NoError(t, h.captureManager.Completion().Wait(ctx))
	select {
	case <-producer.ProductionDone():
	case <-ctx.Done():
		t.Fatal("TLS producer did not retire after flow resumed")
	}
	require.NoError(t, producer.FreezeFinitePass(ctx))
	require.NoError(t, sender.FinishReplayDelivery(ctx))
	require.Len(t, stream.batches, 2)
	for i, original := range originals[1:] {
		batch := <-stream.batches
		require.EqualValues(t, i+1, batch.Sequence)
		require.Len(t, batch.Packets, 1)
		packet := batch.Packets[0]
		facts, err := packetwire.ValidateOfflinePacketProvenance(packet)
		require.NoError(t, err)
		require.Equal(t, original.Packet.Data(), packet.Data)
		require.True(t, original.Packet.Metadata().Timestamp.Equal(facts.Packet.OriginalCapture.Timestamp))
		require.Equal(t, []string{"test-sni"}, packet.GetMatchedFilterIds())
	}
	require.EqualValues(t, len(originals), h.statsCollector.GetCaptured())
	require.Zero(t, h.statsCollector.GetDropped())
	require.Zero(t, h.ForwardingPayloadSnapshot().Bytes)
	require.Zero(t, native.Stats().RetainedBytes)
}
