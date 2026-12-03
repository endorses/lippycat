//go:build hunter || all

package hunter

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func mailForwardingPacket(t *testing.T) capture.PacketInfo {
	t.Helper()
	ethernet := &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{5, 4, 3, 2, 1, 0}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}}
	tcp := &layers.TCP{SrcPort: 12345, DstPort: 25, Seq: 100, SYN: true, Window: 4096}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, tcp, gopacket.Payload("MAIL FROM:<alice@example.test>\r\n")))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(100, 1234), CaptureLength: len(packet.Data()), Length: len(packet.Data()) + 32, InterfaceIndex: 9}
	return capture.PacketInfo{Packet: packet, Interface: "capture0", LinkType: layers.LinkTypeEthernet}
}

func TestHunterForwardEmailPacketPreservesOriginalCaptureAndOfflineIdentity(t *testing.T) {
	for _, explicitScope := range []bool{false, true} {
		t.Run(map[bool]string{false: "packet_scope", true: "explicit_scope"}[explicitScope], func(t *testing.T) {
			info := mailForwardingPacket(t)
			scope, err := observationscope.New(observationscope.Facts{NodeID: "original-observer", ProducerSessionID: "producer-1", CaptureEpoch: "epoch-1", InterfaceName: "capture0", InputFile: "/captures/original.pcapng", FileArgumentIndex: 3, FileArgumentIndexKnown: true, FileSectionID: 2, FileSectionIDKnown: true, FileInterfaceID: 7, FileInterfaceIDKnown: true, ObservationDomain: 42, ObservationDomainKnown: true, IPVersion: observationscope.IPv4, EncapsulationKnown: true})
			require.NoError(t, err)
			capture.StampObservationScope(info.Packet, scope)
			if explicitScope {
				info.ObservationScope = scope
				other, err := observationscope.New(observationscope.Facts{CaptureEpoch: "other"})
				require.NoError(t, err)
				capture.StampObservationScope(info.Packet, other)
			}
			info.SourcePath = "/captures/original.pcapng"
			info.SourceIndex = 3
			info.SourceSequence = 44
			info.SourceInterfaceID = 7
			info.Provenance = &offline.PacketProvenance{SourcePath: info.SourcePath, SourceIndex: 3, LogicalSequence: 44, PhysicalOrdinal: 45, OriginalCapture: info.Packet.Metadata().CaptureInfo, OriginalLinkType: info.LinkType, EffectiveCapture: info.Packet.Metadata().CaptureInfo, EffectiveLinkType: info.LinkType, Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, SectionID: 2, InterfaceID: 7, LinkType: uint32(info.LinkType), Snaplen: 65535}, Locator: offline.Locator{BackingID: 3, Offset: 99, Length: uint32(len(info.Packet.Data()))}}
			original := append([]byte(nil), info.Packet.Data()...)
			originalCapture := info.Packet.Metadata().CaptureInfo
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			batches := make(chan *pipeline.PacketBatch, 2)
			collector := stats.New()
			manager := forwarding.New(forwarding.Config{BatchSize: 1, BatchSink: func(batch *pipeline.PacketBatch) error { batches <- batch; return nil }}, collector, nil, ctx, nil)
			defer manager.Close()
			h := &Hunter{config: Config{HunterID: "forwarding-owner"}, packetProducer: manager, statsCollector: collector}
			metadata := &data.PacketMetadata{Protocol: "SMTP", Info: "matched mail", Email: &data.EmailMetadata{MailFrom: "alice@example.test", RcptTo: []string{"bob@example.test"}, Subject: "retained", BodyPreview: "preview", BodySize: 7}}
			require.NoError(t, h.ForwardEmailPacket(info, metadata))
			require.Len(t, batches, 1)
			batch := <-batches
			require.Len(t, batch.Packets, 1)
			envelope := batch.Packets[0]
			require.Equal(t, original, envelope.Data)
			require.Equal(t, original, info.Packet.Data())
			require.Equal(t, info.LinkType, envelope.LinkType)
			require.Equal(t, originalCapture.Timestamp, envelope.CaptureTime)
			require.Equal(t, originalCapture.CaptureLength, envelope.CaptureLength)
			require.Equal(t, originalCapture.Length, envelope.OriginalLength)
			require.Equal(t, pipeline.SourcePCAPReplay, envelope.Source.Kind)
			require.Equal(t, "forwarding-owner", envelope.Source.NodeID)
			require.Equal(t, scope, envelope.Source.ObservationScope)
			require.Equal(t, info.Interface, envelope.Source.InterfaceName)
			require.Equal(t, info.SourcePath, envelope.Source.InputFile)
			require.Equal(t, info.SourceIndex, envelope.Source.ArgumentIndex)
			require.Equal(t, info.SourceSequence, envelope.Source.LogicalSequence)
			require.Equal(t, info.SourceInterfaceID, envelope.Source.InterfaceIndex)
			require.Same(t, info.Provenance, envelope.Source.PacketProvenance)
			require.Equal(t, uint32(42), envelope.Source.ObservationDomain)
			require.True(t, envelope.Source.ObservationDomainKnown)
			require.True(t, envelope.Stages.Has(pipeline.StageAnalyzed))
			require.True(t, envelope.Stages.Has(pipeline.StageDecoded))
			decoded := &data.PacketMetadata{}
			require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, decoded))
			require.True(t, proto.Equal(metadata, decoded))
		})
	}
}

type mailForwardingBufferProvider struct{ buffer *capture.PacketBuffer }

func (p mailForwardingBufferProvider) GetPacketBuffer() *capture.PacketBuffer { return p.buffer }

type mailForwardingCaptureProcessor struct{ observed chan capture.PacketInfo }

func (p mailForwardingCaptureProcessor) ProcessPacket(info capture.PacketInfo) bool {
	p.observed <- info
	return false
}

func TestHunterForwardEmailPacketRechecksOriginalCapturePolicy(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	collector := stats.New()
	buffer := capture.NewPacketBuffer(ctx, 8)
	observed := make(chan capture.PacketInfo, 4)
	batches := make(chan *pipeline.PacketBatch, 4)
	var allowed atomic.Bool
	allowed.Store(true)
	manager := forwarding.New(forwarding.Config{HunterID: "mail-owner", BatchSize: 1, BatchTimeout: time.Hour, RequireCaptureProvenance: true, CaptureAllowed: func(time.Time) bool { return allowed.Load() }, ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true }, InitialCapturePolicy: []byte("initial"), BatchSink: func(batch *pipeline.PacketBatch) error { batches <- batch; return nil }}, collector, mailForwardingBufferProvider{buffer}, ctx, nil)
	manager.SetPacketProcessor(mailForwardingCaptureProcessor{observed})
	var workers sync.WaitGroup
	workers.Add(1)
	go manager.ForwardPackets(&workers)
	defer func() { cancel(); workers.Wait(); buffer.Close(); require.NoError(t, manager.Close()) }()
	h := &Hunter{config: Config{HunterID: "mail-owner"}, packetProducer: manager, statsCollector: collector}
	captureNext := func() capture.PacketInfo {
		// Model source ownership before this fixture injects a queue record.
		collector.IncrementCaptured()
		require.True(t, buffer.Send(mailForwardingPacket(t)))
		select {
		case info := <-observed:
			return info
		case <-time.After(time.Second):
			t.Fatal("producer did not stamp captured packet")
			return capture.PacketInfo{}
		}
	}
	original := captureNext()
	oldGeneration := capture.CapturePolicyGeneration(original.Packet)
	require.NotZero(t, oldGeneration)
	metadata := &data.PacketMetadata{Email: &data.EmailMetadata{Subject: "original"}}
	require.NoError(t, h.ForwardEmailPacket(original, metadata))
	require.Len(t, batches, 1)
	require.Equal(t, []byte("initial"), (<-batches).SignedCapturePolicy)
	require.NoError(t, manager.ApplyCapturePolicy([]byte("replacement"), func() error { return nil }))
	require.ErrorIs(t, h.ForwardEmailPacket(original, metadata), forwarding.ErrCaptureProvenance)
	require.Empty(t, batches)
	current := captureNext()
	require.NotEqual(t, oldGeneration, capture.CapturePolicyGeneration(current.Packet))
	require.NoError(t, h.ForwardEmailPacket(current, metadata))
	require.Len(t, batches, 1)
	require.Equal(t, []byte("replacement"), (<-batches).SignedCapturePolicy)
	allowed.Store(false)
	require.ErrorIs(t, h.ForwardEmailPacket(current, metadata), forwarding.ErrCaptureProvenance)
	require.Empty(t, batches)
	snapshot := collector.ToProto(0)
	require.Equal(t, uint64(2), snapshot.PacketsCaptured)
	require.Equal(t, uint64(2), snapshot.PacketsDropped)
	require.Zero(t, snapshot.AnalysisLosses)
	require.Zero(t, snapshot.QueueLosses)
	require.Zero(t, snapshot.TransportLosses)
}

func TestHunterRecordEmailLossSeparatesAnalysisAndKnownOriginalLoss(t *testing.T) {
	h := &Hunter{statsCollector: stats.New()}
	h.RecordEmailLoss("metadata_limit", 0)
	h.RecordEmailLoss("packet_limit", 3)
	snapshot := h.statsCollector.ToProto(0)
	require.Equal(t, uint64(2), snapshot.AnalysisLosses)
	require.Equal(t, proto.Uint64(3), snapshot.PacketAnalysisLostOriginalRecords)
	require.Zero(t, snapshot.QueueLosses)
	require.Zero(t, snapshot.PacketsCaptured)
	require.Zero(t, snapshot.PacketsDropped)
	require.Zero(t, snapshot.PacketsForwarded)
	require.Zero(t, snapshot.CaptureLosses)
	require.Zero(t, snapshot.TransportLosses)
	(&Hunter{}).RecordEmailLoss("no_collector", 1)
	require.Error(t, (&Hunter{}).ForwardEmailPacket(capture.PacketInfo{}, nil))
	require.Error(t, (&Hunter{}).ForwardEmailPacket(mailForwardingPacket(t), nil))
}
