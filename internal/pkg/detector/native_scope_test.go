package detector

import (
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestNativeScopedDetectorKeepsCachePrivateAndDisplayedFlowIDOriginal(t *testing.T) {
	clock := observationclock.NewReplay()
	d, err := NewWithDefaultSignaturesClock(DefaultLimits(), clock)
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	a, err := observationscope.New(observationscope.Facts{InputFile: "a.pcap"})
	require.NoError(t, err)
	b, err := observationscope.New(observationscope.Facts{InputFile: "b.pcap"})
	require.NoError(t, err)
	first := nativeScopeTLSPacket(t)
	second := nativeScopeTCPPacket(t, 30000, 443, []byte("INVITE sip:alice@example.test SIP/2.0\r\nVia: SIP/2.0/TCP a\r\nFrom: <sip:alice@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: original\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"))
	first.Metadata().Timestamp = time.Unix(100, 0)
	second.Metadata().Timestamp = time.Unix(101, 0)
	result, err := d.DetectScoped(a, first)
	require.NoError(t, err)
	require.Equal(t, "TLS", result.Protocol)
	result, err = d.DetectScoped(a, second)
	require.NoError(t, err)
	require.Equal(t, "TLS", result.Protocol, "same native file keeps session cache behavior")
	result, err = d.DetectScoped(b, second)
	require.NoError(t, err)
	require.Equal(t, "SIP", result.Protocol)
	require.Equal(t, "SIP", d.Detect(second).Protocol, "live/legacy state cannot inherit file A")
	namespace, err := observationscope.FileStreamKey(b)
	require.NoError(t, err)
	ctx := d.buildContextInNamespace(second, namespace)
	require.NotEqual(t, ctx.FlowID, ctx.LookupKey)
	require.Equal(t, ctx.FlowID, ctx.Flow.FlowID)
	require.NotContains(t, ctx.FlowID, "b.pcap")
	require.Equal(t, time.Unix(101, 0), clock.Now())
}

func TestNativeScopedDetectorSharesLimitsAndResetAcrossFiles(t *testing.T) {
	clock := observationclock.NewReplay()
	d, err := NewWithDefaultSignaturesClock(Limits{MaxFlows: 2, MaxCacheEntries: 2, MaxSIPIPPairs: 2}, clock)
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	for i := 0; i < 10; i++ {
		scope, err := observationscope.New(observationscope.Facts{InputFile: fmt.Sprintf("%d.pcap", i)})
		require.NoError(t, err)
		packet := nativeScopeTLSPacket(t)
		packet.Metadata().Timestamp = time.Unix(100, 0)
		result, err := d.DetectScoped(scope, packet)
		require.NoError(t, err)
		require.Equal(t, "TLS", result.Protocol)
		sip := nativeScopeTCPPacket(t, 30001, 443, []byte("INVITE sip:a@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: raw\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"))
		sip.Metadata().Timestamp = time.Unix(100, 0)
		result, err = d.DetectScoped(scope, sip)
		require.NoError(t, err)
		require.Equal(t, "SIP", result.Protocol)
		stats := d.Telemetry()
		require.LessOrEqual(t, stats.FlowEntries, uint64(2))
		require.LessOrEqual(t, stats.CacheEntries, uint64(2))
		require.Equal(t, uint64(min(i+1, 2)), stats.SIPIPPairEntries)
	}
	require.Positive(t, d.Telemetry().SIPIPPairCapEvictions)
	require.NoError(t, d.ResetReplayAnalysis())
	require.Zero(t, d.Telemetry().FlowEntries)
	require.Zero(t, d.Telemetry().CacheEntries)
	require.Zero(t, d.Telemetry().SIPIPPairEntries)
	require.False(t, clock.Known())
	bad, err := observationscope.New(observationscope.Facts{FileArgumentIndexKnown: true})
	require.NoError(t, err)
	result, err := d.DetectScoped(bad, nativeScopeTLSPacket(t))
	require.ErrorIs(t, err, observationscope.ErrInvalidScope)
	require.Nil(t, result)
	require.False(t, clock.Known(), "invalid file scope cannot advance shared analysis time")
}

func TestNativeScopedDetectorSIPPairPromotionCannotCrossFiles(t *testing.T) {
	d, err := NewWithDefaultSignaturesClock(DefaultLimits(), observationclock.NewReplay())
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	a, err := observationscope.New(observationscope.Facts{InputFile: "a.pcap"})
	require.NoError(t, err)
	b, err := observationscope.New(observationscope.Facts{InputFile: "b.pcap"})
	require.NoError(t, err)
	request := nativeScopeTCPPacket(t, 30000, 443, []byte("INVITE sip:a@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: original\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"))
	request.Metadata().Timestamp = time.Unix(100, 0)
	result, err := d.DetectScoped(a, request)
	require.NoError(t, err)
	require.Equal(t, "SIP", result.Protocol)
	teardown := nativeScopeTCPPacket(t, 30001, 443, nil)
	teardown.Layer(layers.LayerTypeIPv4).(*layers.IPv4).TOS = 46 << 2
	teardown.TransportLayer().(*layers.TCP).RST = true
	teardown.Metadata().Timestamp = time.Unix(101, 0)
	result, err = d.DetectScoped(b, teardown)
	require.NoError(t, err)
	require.NotEqual(t, "SIP", result.Protocol, "sibling file has no SIP pair history")
	result, err = d.DetectScoped(a, teardown)
	require.NoError(t, err)
	require.Equal(t, "SIP", result.Protocol, "same-file pair promotion remains available")
	teardown.Metadata().Timestamp = time.Unix(100, 0).Add(30 * time.Minute)
	result, err = d.DetectScoped(a, teardown)
	require.NoError(t, err)
	require.NotEqual(t, "SIP", result.Protocol, "expiry is inclusive before lookup")
	teardown.Metadata().Timestamp = time.Unix(101, 0)
	result, err = d.DetectScoped(a, teardown)
	require.NoError(t, err)
	require.NotEqual(t, "SIP", result.Protocol, "backward time cannot revive expired promotion")
}

func nativeScopeTCPPacket(t *testing.T, srcPort, dstPort uint16, payload []byte) gopacket.Packet {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(srcPort), DstPort: layers.TCPPort(dstPort), ACK: true, PSH: true}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload(payload)))
	return gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
}
func nativeScopeTLSPacket(t *testing.T) gopacket.Packet {
	return nativeScopeTCPPacket(t, 30000, 443, []byte{0x16, 3, 1, 0, 0x10, 1, 0, 0, 0x0c, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0})
}
