//go:build processor || tap || all

package processor

import (
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestVirtualHunterReportsReassemblyAdmissionLossWithoutPacketLoss(t *testing.T) {
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 8, SinkQueueSize: 8})
	require.NoError(t, err)
	require.NoError(t, dispatcher.Start(t.Context()))
	defer func() { require.NoError(t, dispatcher.Close(t.Context())) }()
	runtime, err := eventanalysis.New(eventanalysis.Config{Dispatcher: dispatcher, MaxReassemblyStreams: 1})
	require.NoError(t, err)
	defer runtime.Close()
	p := &Processor{
		packetSource: source.NewLocalSource(source.DefaultLocalSourceConfig()),
		config:       Config{ProcessorID: "tap"}, eventRuntime: runtime,
		sessionOutputManager: newSessionOutputManager(nil, nil),
	}
	for i := 0; i < 3; i++ {
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
		tcp := &layers.TCP{SrcPort: layers.TCPPort(40000 + i), DstPort: 80, Seq: 100, SYN: true}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		bytes := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(bytes, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp))
		packet := gopacket.NewPacket(bytes.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(100+int64(i), 0), CaptureLength: len(bytes.Bytes()), Length: len(bytes.Bytes())}
		require.NoError(t, runtime.ObservePacket(eventanalysis.Source{NodeID: "tap", CaptureSource: "tap-local"}, capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeRaw}))
	}
	require.EqualValues(t, 2, runtime.Stats().ReassemblyRejected)
	status := p.SynthesizeVirtualHunter().GetStats()
	require.EqualValues(t, 2, status.AnalysisLosses, "refused analysis admissions must remain visible at the existing status boundary")
	require.Zero(t, status.PacketsDropped, "analysis refusal does not imply raw capture or forwarding loss")
	require.Zero(t, status.CaptureLosses)
	// The admitted connection can independently lose semantic integrity. Report
	// that once, without relabeling either rejection or corruption as packet loss.
	for _, payload := range []string{"ORIGINAL", "CONFLICT"} {
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
		tcp := &layers.TCP{SrcPort: 40000, DstPort: 80, Seq: 109}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload(payload)))
		packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(103, 0), CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}
		require.NoError(t, runtime.ObservePacket(eventanalysis.Source{NodeID: "tap", CaptureSource: "tap-local"}, capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeRaw}))
	}
	require.EqualValues(t, 1, runtime.Stats().ReassemblyAborts)
	status = p.SynthesizeVirtualHunter().GetStats()
	require.EqualValues(t, 3, status.AnalysisLosses)
	require.Zero(t, status.PacketsDropped)
	require.Zero(t, status.CaptureLosses)

}
