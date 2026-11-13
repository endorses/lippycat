package detector

import (
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestLiveScopedDetectorSharesLimitsAndPreservesPublicFlowID(t *testing.T) {
	now := time.Unix(100, 0)
	d, err := NewWithDefaultSignaturesClock(Limits{MaxFlows: 2, MaxCacheEntries: 2, MaxSIPIPPairs: 2}, observationclock.NewLive(func() time.Time { return now }))
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	packet := nativeScopeTLSPacket(t)
	publicID := d.BuildContext(packet).FlowID
	for i := 0; i < 10; i++ {
		scope, err := observationscope.New(observationscope.Facts{InterfaceName: fmt.Sprintf("eth%d", i), ObservationDomainKnown: true})
		require.NoError(t, err)
		packet.Metadata().Timestamp = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
		result, err := d.DetectScoped(scope, packet)
		require.NoError(t, err)
		require.Equal(t, "TLS", result.Protocol)
		ctx := d.buildContextInNamespace(packet, "live-observation-v1\x00"+scope.LocalKey())
		require.Equal(t, publicID, ctx.FlowID)
		require.Equal(t, publicID, ctx.Flow.FlowID)
		require.NotEqual(t, publicID, ctx.LookupKey)
		sip := nativeScopeTCPPacket(t, 30001, 443, []byte("INVITE sip:a@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: raw\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"))
		result, err = d.DetectScoped(scope, sip)
		require.NoError(t, err)
		require.Equal(t, "SIP", result.Protocol)
		stats := d.Telemetry()
		require.LessOrEqual(t, stats.FlowEntries, uint64(2))
		require.LessOrEqual(t, stats.CacheEntries, uint64(2))
		require.Equal(t, uint64(min(i+1, 2)), stats.SIPIPPairEntries)
	}
	require.Positive(t, d.Telemetry().SIPIPPairCapEvictions)
	require.Equal(t, now, d.ObservationClock().Now())
}

func TestLiveScopedDetectorSIPPairPromotionCannotCrossPhysicalInterfaces(t *testing.T) {
	d, err := NewWithDefaultSignaturesClock(DefaultLimits(), observationclock.NewLive(nil))
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	a, err := observationscope.New(observationscope.Facts{InterfaceName: "eth0", ObservationDomainKnown: true})
	require.NoError(t, err)
	b, err := observationscope.New(observationscope.Facts{InterfaceName: "eth1", ObservationDomainKnown: true})
	require.NoError(t, err)
	request := nativeScopeTCPPacket(t, 30000, 443, []byte("INVITE sip:a@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: original\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"))
	result, err := d.DetectScoped(a, request)
	require.NoError(t, err)
	require.Equal(t, "SIP", result.Protocol)
	teardown := nativeScopeTCPPacket(t, 30001, 443, nil)
	teardown.Layer(layers.LayerTypeIPv4).(*layers.IPv4).TOS = 46 << 2
	teardown.TransportLayer().(*layers.TCP).RST = true
	result, err = d.DetectScoped(b, teardown)
	require.NoError(t, err)
	require.NotEqual(t, "SIP", result.Protocol)
	result, err = d.DetectScoped(a, teardown)
	require.NoError(t, err)
	require.Equal(t, "SIP", result.Protocol)
}

func TestLiveScopedDetectorKeepsUnknownEncapsulationDistinct(t *testing.T) {
	d, err := NewWithDefaultSignaturesClock(DefaultLimits(), observationclock.NewLive(nil))
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	facts := observationscope.Facts{InterfaceName: "eth0"}
	unknown, err := observationscope.New(facts)
	require.NoError(t, err)
	facts.EncapsulationKnown = true
	empty, err := observationscope.New(facts)
	require.NoError(t, err)
	tls := nativeScopeTLSPacket(t)
	sip := nativeScopeTCPPacket(t, 30000, 443, []byte("INVITE sip:a@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: original\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"))
	result, err := d.DetectScoped(unknown, tls)
	require.NoError(t, err)
	require.Equal(t, "TLS", result.Protocol)
	result, err = d.DetectScoped(empty, sip)
	require.NoError(t, err)
	require.Equal(t, "SIP", result.Protocol)
	result, err = d.DetectScoped(unknown, sip)
	require.NoError(t, err)
	require.Equal(t, "TLS", result.Protocol)
	require.Equal(t, "SIP", d.Detect(sip).Protocol, "legacy unscoped callers retain a separate existing namespace")
}
