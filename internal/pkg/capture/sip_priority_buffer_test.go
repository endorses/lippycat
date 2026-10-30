package capture

import (
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"os"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

func TestSIPPriorityBufferUsesReplayClockAndObservationalTelemetry(t *testing.T) {
	pb := newDeterministicPacketBuffer(8, 8, nil)
	pb.now = func() time.Time { t.Fatal("offline classification used live clock"); return time.Time{} }
	pb.sipFlows.idleTimeout = time.Second
	first := orderedTCPPacket(t, false, 1, "ack", "INVITE sip:a@example.test SIP/2.0\r\n")
	first.SourcePath = "capture.pcap"
	first.Packet.Metadata().Timestamp = time.Unix(50, 0)
	require.True(t, pb.Send(first))
	_, active := pb.GetSIPFlowClassifierStats()
	require.Equal(t, 1, active, "telemetry must not advance replay time with wall time")
	next := orderedTCPPacket(t, true, 2, "ack", "continuation")
	next.SourcePath = first.SourcePath
	next.Packet.Metadata().Timestamp = first.Packet.Metadata().Timestamp.Add(time.Second)
	require.True(t, pb.SendBlocking(next))
	require.Len(t, pb.sipCh, 1)
	require.Len(t, pb.ch, 1, "expiry at the exact replay deadline precedes continuation lookup")
	stats, active := pb.GetSIPFlowClassifierStats()
	require.Zero(t, active)
	require.EqualValues(t, 1, stats.IdleExpirations)
}

func TestSIPPriorityBufferScopesPromotionAndPredecessorsTogether(t *testing.T) {
	pb := newDeterministicPacketBuffer(8, 8, nil)
	scope := func(domain uint32, iface string) observationscope.Scope {
		s, err := observationscope.New(observationscope.Facts{NodeID: "edge", CaptureEpoch: "epoch", ObservationDomain: domain, ObservationDomainKnown: true, InterfaceName: iface})
		require.NoError(t, err)
		return s
	}
	handshake := orderedTCPPacket(t, false, 1, "syn", "")
	handshake.ObservationScope = scope(0, "mirror-a")
	require.True(t, pb.Send(handshake))
	other := orderedTCPPacket(t, false, 2, "ack", "INVITE sip:a@example.test SIP/2.0\r\n")
	other.ObservationScope = scope(1, "other")
	require.True(t, pb.Send(other))
	require.Len(t, pb.sipCh, 1, "a different explicit domain has no regular predecessor")
	continuation := orderedTCPPacket(t, true, 3, "ack", "body")
	continuation.ObservationScope = scope(0, "mirror-b")
	require.True(t, pb.Send(continuation))
	require.EqualValues(t, 1, pb.GetSIPClassified(), "promotion cannot cross domains")
	same := orderedTCPPacket(t, false, 4, "ack", "INVITE sip:a@example.test SIP/2.0\r\n")
	same.ObservationScope = scope(0, "mirror-b")
	require.True(t, pb.Send(same))
	require.EqualValues(t, 1, pb.SIPOrdered(), "physical mirrors share the supplied domain and predecessor")
	require.Len(t, pb.ch, 3)
}

func TestSIPPriorityBufferValidatesBeforeStartingAndOwnsConfig(t *testing.T) {
	_, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 1, SIPPriority: SIPPriorityConfig{PromotionMaxFlows: -1}})
	require.Error(t, err)
	ports := []uint16{5070}
	pb, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 1, SIPPriority: SIPPriorityConfig{PromotionMaxFlows: 2, PortHints: true, CleartextPorts: ports}})
	require.NoError(t, err)
	defer pb.Close()
	ports[0] = 5060
	tcp := testTCP(41000, 5070, "opaque cleartext")
	require.True(t, pb.sipFlows.classify(testIPv4("192.0.2.1", "192.0.2.2"), tcp, time.Unix(1, 0)))
	require.Equal(t, 2, pb.sipFlows.maxEntries)
}

func TestSIPPriorityReplayNonTCPRecordAdvancesExpiry(t *testing.T) {
	pb := newDeterministicPacketBuffer(8, 8, nil)
	pb.sipFlows.idleTimeout = time.Second
	first := orderedTCPPacket(t, false, 1, "ack", "INVITE sip:a@example.test SIP/2.0\r\n")
	first.SourcePath = "capture.pcap"
	first.Packet.Metadata().Timestamp = time.Unix(50, 0)
	require.True(t, pb.Send(first))
	ordinary := testUDPPacketInfo("not SIP")
	ordinary.SourcePath = first.SourcePath
	ordinary.Packet.Metadata().Timestamp = time.Unix(51, 0)
	require.True(t, pb.Send(ordinary))
	backward := orderedTCPPacket(t, false, 2, "ack", "continuation")
	backward.SourcePath = first.SourcePath
	backward.Packet.Metadata().Timestamp = time.Unix(50, 500000000)
	require.True(t, pb.Send(backward))
	require.EqualValues(t, 1, pb.GetSIPClassified(), "a backward TCP timestamp must not restore a promotion expired by other input")
	_, active := pb.GetSIPFlowClassifierStats()
	require.Zero(t, active)
}

func TestSIPPriorityActualUnscopedFileCaptureUsesRecordTime(t *testing.T) {
	first := orderedTCPPacket(t, false, 1, "ack", "INVITE sip:a@example.test SIP/2.0\r\n")
	next := orderedTCPPacket(t, false, 2, "ack", "continuation")
	path := writeSafetyPCAP(t, []safetyRecord{{first.Packet.Data(), time.Unix(50, 0)}, {next.Packet.Data(), time.Unix(51, 0)}})
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	buffer, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 8, SIPPriority: SIPPriorityConfig{PromotionIdleTimeout: time.Second}})
	require.NoError(t, err)
	defer buffer.Close()
	buffer.now = func() time.Time { t.Fatal("unscoped file capture used live classification clock"); return time.Time{} }
	var startup error
	InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{pcaptypes.CreateOfflineInterface(file)}, "", buffer, func(_ []layers.LinkType, err error) { startup = err })
	require.NoError(t, startup)
	buffer.CloseInputs()
	count := 0
	for info := range buffer.Receive() {
		require.EqualValues(t, count, info.SourceSequence)
		count++
		require.Equal(t, path, info.SourcePath)
		require.Zero(t, info.SourceIndex)
		require.False(t, info.ObservationScope.Available(), "clock selection must not require invented provenance")
	}
	require.Equal(t, 2, count)
	require.EqualValues(t, 1, buffer.GetSIPClassified())
	stats, _ := buffer.GetSIPFlowClassifierStats()
	require.EqualValues(t, 1, stats.IdleExpirations)
}

func TestSIPPriorityFileArgumentsRemainDistinctWithObservationStamp(t *testing.T) {
	scope, err := observationscope.New(observationscope.Facts{NodeID: "hunter", CaptureEpoch: "epoch", InputFile: "same.pcap"})
	require.NoError(t, err)
	first := orderedTCPPacket(t, false, 1, "ack", "INVITE sip:a@example.test SIP/2.0\r\n")
	first.SourcePath, first.SourceIndex, first.ObservationScope = "same.pcap", 1, scope
	body := orderedTCPPacket(t, true, 2, "ack", "body")
	body.SourcePath, body.SourceIndex, body.ObservationScope = "same.pcap", 1, scope
	classifier := newTCPSIPFlowClassifier()
	require.True(t, classifier.classifyPacket(first, time.Unix(1, 0)))
	require.True(t, classifier.classifyPacket(body, time.Unix(1, 0)))
	body.SourceIndex++
	require.False(t, classifier.classifyPacket(body, time.Unix(1, 0)), "a supplied stamp without an argument index cannot merge repeated file arguments")
}
