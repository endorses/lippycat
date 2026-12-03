//go:build hunter || all

package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func httpIngressOriginal(t *testing.T, seq uint32, payload string) capture.PacketInfo {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}, Protocol: layers.IPProtocolTCP}
	tcp := &layers.TCP{SrcPort: 12345, DstPort: 80, Seq: seq, ACK: true, Window: 4096}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{5, 4, 3, 2, 1, 0}, EthernetType: layers.EthernetTypeIPv4}, ip, tcp, gopacket.Payload(payload)))
	pkt := gopacket.NewPacket(b.Bytes(), layers.LinkTypeEthernet, gopacket.Default)
	pkt.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(123, int64(seq)), Length: len(b.Bytes()), CaptureLength: len(b.Bytes())}
	return capture.PacketInfo{Packet: pkt, Interface: "mirror", LinkType: layers.LinkTypeEthernet}
}

func TestConcreteHTTPHunterPreservesOriginalsThroughProducerSeal(t *testing.T) {
	stream := httpcapture.DefaultHTTPStreamFactoryConfig()
	stream.MaxHeaderBytes = 1024
	framing, err := httpcapture.HunterFramingReservation(stream)
	require.NoError(t, err)
	h, err := New(Config{HunterID: "http-edge", ProcessorAddr: "processor:55555", SupportedFilterTypes: []string{"bpf", "ip_address", "http_host", "http_path"}, HTTPPacketProcessorFactory: func(ctx context.Context, h *Hunter) (*httpcapture.HTTPPacketProcessor, error) {
		return httpcapture.NewHTTPPacketProcessor(ctx, h, httpcapture.NewContentFilter(httpcapture.ContentFilterConfig{Methods: []string{"GET"}}), httpcapture.HTTPHunterProcessorConfig{Stream: stream, FramingBytes: framing, Buffer: httpcapture.HunterBufferConfig{MaxBytes: 16 << 20, MaxPackets: 16, MaxSessions: 2, MaxContentBytes: 16 << 20, MaxBodySize: 65536}})
	}})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	require.NoError(t, af.SetSourceID("http-edge"))
	require.NoError(t, af.SetHTTPSelectionEnabled(true))
	h.applicationFilter = af
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "host", Enabled: true, Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "example.test"}}))
	var batches []*pipeline.PacketBatch
	producer := forwarding.New(forwarding.Config{HunterID: "http-edge", BatchSize: 16, BatchTimeout: time.Hour, BatchSink: func(b *pipeline.PacketBatch) error { batches = append(batches, b); return nil }}, h.statsCollector, nil, context.Background(), nil)
	h.packetProducer = producer
	start := h.statsCollector.ToProto(0)
	require.NotNil(t, start.PacketAnalysisLostOriginalRecords)
	require.Zero(t, start.GetPacketAnalysisLostOriginalRecords())
	short := httpIngressOriginal(t, 1, "GET /short HTTP/1.1\r\nHost: example.test\r\n\r\n")
	short.Packet.Metadata().Length += 7
	require.False(t, h.packetProcessor.ProcessPacket(short))
	first := httpIngressOriginal(t, 100, "GET /split HTTP/1.1\r\nHo")
	second := httpIngressOriginal(t, 100+uint32(len(first.Packet.TransportLayer().LayerPayload())), "st: example.test\r\n\r\n")
	// One matching owner must never lend authority to the other owner's bytes.
	mixed := httpIngressOriginal(t, 100+uint32(len(first.Packet.TransportLayer().LayerPayload())+len(second.Packet.TransportLayer().LayerPayload())), "GET /yes HTTP/1.1\r\nHost: example.test\r\n\r\nPOST /no HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n")
	require.False(t, h.packetProcessor.ProcessPacket(first))
	require.False(t, h.packetProcessor.ProcessPacket(second))
	require.False(t, h.packetProcessor.ProcessPacket(mixed))
	h.ownedHTTPProcessor.FinishCapture()
	require.Empty(t, batches, "completed originals remain in producer custody until sealing")
	require.Positive(t, h.ownedHTTPProcessor.GetBufferStats().RetainedPackets)
	producer.SendBatch()
	require.Len(t, batches, 1)
	require.Len(t, batches[0].Packets, 2)
	heartbeat := h.statsCollector.ToProto(0)
	require.Positive(t, h.ownedHTTPProcessor.GetBufferStats().LostPackets)
	require.Equal(t, h.ownedHTTPProcessor.GetBufferStats().LostPackets, heartbeat.GetPacketAnalysisLostOriginalRecords())
	require.True(t, batches[0].Stats.PacketAnalysisLostOriginalRecordsKnown)
	require.Equal(t, heartbeat.GetPacketAnalysisLostOriginalRecords(), batches[0].Stats.PacketAnalysisLostOriginalRecords)
	require.Equal(t, heartbeat.CounterEpoch, batches[0].Stats.CounterEpoch)
	require.Zero(t, heartbeat.QueueLosses)
	require.EqualValues(t, 2, heartbeat.PacketsMatched)
	require.Equal(t, heartbeat.PacketsMatched, batches[0].Stats.FilteredMatched)
	require.EqualValues(t, 2, batches[0].Stats.SelectedPacketProducts)
	require.Zero(t, heartbeat.GetBestEffortHandedOffPacketProducts())
	for i, info := range []capture.PacketInfo{first, second} {
		got := batches[0].Packets[i]
		require.Equal(t, info.Packet.Data(), got.Data)
		require.Equal(t, info.Packet.Metadata().Timestamp, got.CaptureTime)
		require.Equal(t, info.Packet.Metadata().Length, got.OriginalLength)
		require.Equal(t, "mirror", got.Source.InterfaceName)
		require.Equal(t, []string{"host"}, got.MatchedFilterIDs)
		require.Empty(t, got.DirectMatchedFilterIDs)
		require.Equal(t, []string{"host"}, got.InheritedMatchedFilterIDs)
	}
	require.Zero(t, h.ownedHTTPProcessor.GetBufferStats().RetainedPackets)
}
