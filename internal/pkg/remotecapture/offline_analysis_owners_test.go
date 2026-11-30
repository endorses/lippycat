package remotecapture

import (
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	dnsparser "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func monitoringDNSExchangePacket(t *testing.T, response bool, id uint16, at time.Time) *data.CapturedPacket {
	t.Helper()
	src, dst, sport, dport := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 53), uint16(53000), uint16(53)
	if response {
		src, dst, sport, dport = dst, src, dport, sport
	}
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: src, DstIP: dst, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	dns := &layers.DNS{ID: id, QR: response, RD: true, Questions: []layers.DNSQuestion{{Name: []byte("clock.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{5, 4, 3, 2, 1, 0}, EthernetType: layers.EthernetTypeIPv4}, ip, udp, dns))
	return &data.CapturedPacket{Data: buffer.Bytes(), LinkType: uint32(layers.LinkTypeEthernet), TimestampNs: at.UnixNano(), CaptureLength: uint32(len(buffer.Bytes())), OriginalLength: uint32(len(buffer.Bytes())), InterfaceName: "eth0", InterfaceIndex: 2}
}
func monitoringFileBatch(t *testing.T, response bool, id uint16, at, high time.Time, node, session, epoch string) *data.PacketBatch {
	t.Helper()
	packet := remoteOfflinePacket(t, monitoringDNSExchangePacket(t, response, id, at), at, high, false)
	packet.OfflineProvenance.CaptureEpoch = epoch
	return &data.PacketBatch{HunterId: node, ProducerSessionId: session, CaptureEpoch: "outer-transport", Packets: []*data.CapturedPacket{packet}, MonitorEventAnalysis: data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_CLIENT_REQUIRED}
}
func enableMonitoringDNSCorrelation(analysis *packetEventAnalysis) {
	policy := eventconfig.Default()
	dns := policy.EffectiveDNS()
	limits := dnsparser.DefaultCorrelationConfig()
	dns.QueryCorrelation = &limits
	policy.DNS = &dns
	analysis.client.eventAnalysis = &policy
}

func monitoringDNSResponses(handler *MockEventHandler) []events.DNSEvent {
	var result []events.DNSEvent
	for _, batch := range handler.EventBatches {
		for _, event := range batch.Events {
			if dns, ok := event.(events.DNSEvent); ok && dns.IsResponse {
				result = append(result, dns)
			}
		}
	}
	return result
}

func TestRemoteMonitoringOfflineOwnersDoNotShareFileOrLiveHighWater(t *testing.T) {
	for _, variant := range []string{"physical-pass", "producer-session", "source-node"} {
		t.Run(variant, func(t *testing.T) {
			analysis, handler := newMonitoringAnalysis(t)
			enableMonitoringDNSCorrelation(analysis)
			base := time.Unix(100, 0)
			first := monitoringFileBatch(t, false, 7, base, base, "file-a", "session-a", "pass-a")
			otherNode, otherSession, otherEpoch := "file-a", "session-a", "pass-a"
			switch variant {
			case "physical-pass":
				otherEpoch = "pass-b"
			case "producer-session":
				otherSession = "session-b"
			case "source-node":
				otherNode = "file-b"
			}
			live := func(response bool, at time.Time) *data.PacketBatch {
				return &data.PacketBatch{HunterId: "live", Packets: []*data.CapturedPacket{monitoringDNSExchangePacket(t, response, 7, at)}, MonitorEventAnalysis: data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_CLIENT_REQUIRED}
			}
			require.NoError(t, analysis.observe(live(false, base)))
			require.NoError(t, analysis.observe(first))
			far := base.Add(time.Hour)
			require.NoError(t, analysis.observe(monitoringFileBatch(t, false, 7, far, far, otherNode, otherSession, otherEpoch)))
			require.NoError(t, analysis.observe(monitoringFileBatch(t, true, 7, far.Add(10*time.Millisecond), far.Add(10*time.Millisecond), otherNode, otherSession, otherEpoch)))
			require.NoError(t, analysis.observe(monitoringFileBatch(t, true, 7, base.Add(25*time.Millisecond), base.Add(25*time.Millisecond), "file-a", "session-a", "pass-a")))
			require.NoError(t, analysis.observe(live(true, base.Add(35*time.Millisecond))))
			flushMonitoringAnalysis(t, analysis)
			responses := monitoringDNSResponses(handler)
			require.Len(t, responses, 3)
			require.Equal(t, 10*time.Millisecond, responses[0].RTT)
			require.Equal(t, 25*time.Millisecond, responses[1].RTT, "unrelated physical owner must not expire this file request")
			require.Equal(t, 35*time.Millisecond, responses[2].RTT, "file progress must not age the live lane")
			require.EqualValues(t, 3, analysis.runtime.Stats().DNSQueries.Correlated)
		})
	}
}

func TestRemoteMonitoringFilesInSamePassShareProgress(t *testing.T) {
	analysis, handler := newMonitoringAnalysis(t)
	enableMonitoringDNSCorrelation(analysis)
	base := time.Unix(100, 0)
	require.NoError(t, analysis.observe(monitoringFileBatch(t, false, 7, base, base, "file", "session", "pass")))
	nextFile := monitoringFileBatch(t, false, 8, base.Add(time.Minute), base.Add(time.Minute), "file", "session", "pass")
	nextFile.Packets[0].OfflineProvenance.InputFile = "second.pcapng"
	nextFile.Packets[0].OfflineProvenance.ArgumentIndex = 1
	require.NoError(t, analysis.observe(nextFile))
	require.NoError(t, analysis.observe(monitoringFileBatch(t, true, 7, base.Add(25*time.Millisecond), base.Add(time.Minute), "file", "session", "pass")))
	flushMonitoringAnalysis(t, analysis)
	responses := monitoringDNSResponses(handler)
	require.Len(t, responses, 1)
	require.Zero(t, responses[0].RTT, "source-order progress in one physical pass expires earlier file state")
	require.Positive(t, analysis.runtime.Stats().DNSQueries.Expired)
}

func TestRemoteMonitoringOfflineOwnersKeepOneGlobalCorrelationLimit(t *testing.T) {
	analysis, _ := newMonitoringAnalysis(t)
	policy := eventconfig.Default()
	dns := policy.EffectiveDNS()
	limits := dnsparser.CorrelationConfig{MaxPending: 1, MaxBytes: 1 << 20, MaxAge: time.Minute}
	dns.QueryCorrelation = &limits
	policy.DNS = &dns
	analysis.client.eventAnalysis = &policy
	base := time.Unix(100, 0)
	require.NoError(t, analysis.observe(monitoringFileBatch(t, false, 7, base, base, "file", "session", "a")))
	runtime := analysis.runtime
	for _, epoch := range []string{"b", "c", "d"} {
		require.NoError(t, analysis.observe(monitoringFileBatch(t, false, 7, base, base, "file", "session", epoch)))
		require.Same(t, runtime, analysis.runtime)
		require.Equal(t, 1, analysis.runtime.Stats().DNSQueries.Entries, "a replay owner cannot gain a fresh per-file limit")
	}
	stats := analysis.runtime.Stats()
	require.EqualValues(t, 4, stats.Observed)
	require.EqualValues(t, 3, stats.DNSQueries.CapacityRefused)
}

func TestRemoteMonitoringMissingFileProgressDoesNotBecomeCaptureClock(t *testing.T) {
	analysis, handler := newMonitoringAnalysis(t)
	at := time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)
	batch := monitoringFileBatch(t, false, 7, at, at, "file", "session", "pass")
	batch.Packets[0].OfflineProvenance.ObservationTime = nil
	require.Error(t, analysis.observe(batch), "stateful file analysis cannot invent absent observation progress")
	require.Zero(t, analysis.runtime.Stats().Observed)
	flushMonitoringAnalysis(t, analysis)
	require.Empty(t, handler.EventBatches)
	display, err := analysis.client.convertToPacketDisplayE(batch.Packets[0], "file")
	require.NoError(t, err)
	require.True(t, display.Timestamp.Equal(at), "display keeps supplied physical time despite unavailable retention progress")
	require.Nil(t, batch.Packets[0].OfflineProvenance.ObservationTime)
}
