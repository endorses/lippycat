//go:build processor || tap || all

package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

var enrichmentScopeTLS = []byte{0x16, 3, 1, 0, 0x10, 1, 0, 0, 0x0c, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0}

func enrichmentScopeBatch(t *testing.T, payload []byte, at, high time.Time, epoch string) *source.PacketBatch {
	t.Helper()
	ethernet := &layers.Ethernet{SrcMAC: []byte{2, 0, 0, 0, 0, 1}, DstMAC: []byte{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}, Protocol: layers.IPProtocolTCP}
	tcp := &layers.TCP{SrcPort: 19000, DstPort: 19001, ACK: true}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, tcp, gopacket.Payload(payload)))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}
	envelope := pipeline.NewDecodedPacketEnvelope(packet, layers.LinkTypeEthernet)
	scope, err := observationscope.New(observationscope.Facts{NodeID: "tap", CaptureEpoch: epoch, InterfaceName: "a"})
	require.NoError(t, err)
	envelope.Source = pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, ObservationScope: scope, ObservationTime: high, ObservationTimeKnown: true}
	return &source.PacketBatch{SourceID: "tap", HistoricalReplay: true, Envelopes: []*pipeline.PacketEnvelope{envelope}}
}

func TestProcessorOwnedEnrichmentActualBatchAndShutdownIsolation(t *testing.T) {
	global := detector.GetDefaultIfInitialized()
	first, err := newTestProcessor(t, Config{ProcessorID: "first", ListenAddr: "127.0.0.1:0", EnableDetection: true})
	require.NoError(t, err)
	second, err := newTestProcessor(t, Config{ProcessorID: "second", ListenAddr: "127.0.0.1:0", EnableDetection: true})
	require.NoError(t, err)
	one := first.subscriberManager.Add("first-observer")
	two := second.subscriberManager.Add("second-observer")
	at := time.Unix(-1000, 0)
	process := func(p *Processor, out <-chan *data.PacketBatch, payload []byte, high time.Time) *data.PacketMetadata {
		p.processBatch(enrichmentScopeBatch(t, payload, at, high, "pass"))
		select {
		case batch := <-out:
			require.NotNil(t, batch)
			require.Len(t, batch.Packets, 1)
			return batch.Packets[0].Metadata
		case <-time.After(time.Second):
			t.Fatal("processor failed to publish enriched packet")
			return nil
		}
	}
	require.Equal(t, "TLS", process(first, one, enrichmentScopeTLS, at).Protocol)
	metadata := process(second, two, []byte("unrecognized"), at)
	require.True(t, metadata == nil || metadata.Protocol != "TLS", "separate processors cannot share cached detection")
	require.Equal(t, "TLS", process(second, two, enrichmentScopeTLS, at).Protocol)
	require.NoError(t, first.Shutdown())
	require.Zero(t, first.detector.Telemetry().FlowEntries)
	require.Equal(t, "TLS", process(second, two, []byte("unrecognized"), at).Protocol, "shutdown retires only the owned detector")
	metadata = process(second, two, []byte("unrecognized"), at.Add(10*time.Minute))
	require.True(t, metadata == nil || metadata.Protocol != "TLS", "actual native batch stamp expires cache before detection")
	require.Same(t, global, detector.GetDefaultIfInitialized())
}
