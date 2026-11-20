package detector

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func detectorFilePhysicalScope(t *testing.T, index uint32, known bool) observationscope.Scope {
	t.Helper()
	scope, err := observationscope.New(observationscope.Facts{InputFile: "any.pcapng", CaptureEpoch: "pass", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true, InterfaceIndex: index, InterfaceIndexKnown: known})
	require.NoError(t, err)
	return scope
}

func TestDetectorFilePhysicalInterfaceNamespace(t *testing.T) {
	unknown := detectorFilePhysicalScope(t, 0, false)
	legacy, err := observationscope.FileStreamKey(unknown)
	require.NoError(t, err)
	namespace, err := detectorScopedNamespace(unknown)
	require.NoError(t, err)
	require.Equal(t, legacy, namespace, "unavailable physical index retains its existing namespace")
	seen := map[string]bool{namespace: true}
	for _, index := range []uint32{0, 3, 4, ^uint32(0)} {
		scope := detectorFilePhysicalScope(t, index, true)
		namespace, err := detectorScopedNamespace(scope)
		require.NoError(t, err)
		require.False(t, seen[namespace], "known physical indices, including zero, must not alias")
		seen[namespace] = true
		shared, err := observationscope.FileStreamKey(scope)
		require.NoError(t, err)
		require.Equal(t, legacy, shared, "the shared file stream projection is unchanged")
		facts := scope.Facts()
		facts.InterfaceName = "display-only-alias"
		alias, err := observationscope.New(facts)
		require.NoError(t, err)
		aliasNamespace, err := detectorScopedNamespace(alias)
		require.NoError(t, err)
		require.Equal(t, namespace, aliasNamespace, "display labels cannot split one physical input")
	}
}

func TestDetectorFilePhysicalInterfaceSeparatesCacheAndSIPPromotion(t *testing.T) {
	d, err := NewWithDefaultSignaturesClock(DefaultLimits(), observationclock.NewReplay())
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	empty, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true})
	require.NoError(t, err)
	first, other := detectorFilePhysicalScope(t, 3, true), detectorFilePhysicalScope(t, 4, true)
	tls := nativeScopeTLSPacket(t)
	tls.Metadata().Timestamp = time.Unix(100, 0)
	sip := nativeScopeTCPPacket(t, 30000, 443, []byte("INVITE sip:alice@example.test SIP/2.0\r\nFrom: <sip:alice@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: cooked\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"))
	sip.Metadata().Timestamp = time.Unix(101, 0)
	result, err := d.DetectScopedWithEncapsulation(first, empty, tls)
	require.NoError(t, err)
	require.Equal(t, "TLS", result.Protocol)
	result, err = d.DetectScopedWithEncapsulation(first, empty, sip)
	require.NoError(t, err)
	require.Equal(t, "TLS", result.Protocol, "same physical interface retains session cache behavior")
	result, err = d.DetectScopedWithEncapsulation(other, empty, sip)
	require.NoError(t, err)
	require.Equal(t, "SIP", result.Protocol, "another cooked physical interface cannot inherit TLS")
	teardown := nativeScopeTCPPacket(t, 30001, 443, nil)
	teardown.Layer(layers.LayerTypeIPv4).(*layers.IPv4).TOS = 46 << 2
	teardown.TransportLayer().(*layers.TCP).RST = true
	teardown.Metadata().Timestamp = time.Unix(102, 0)
	result, err = d.DetectScopedWithEncapsulation(first, empty, teardown)
	require.NoError(t, err)
	require.NotEqual(t, "SIP", result.Protocol, "another physical interface cannot borrow SIP endpoint-pair promotion")
	result, err = d.DetectScopedWithEncapsulation(other, empty, teardown)
	require.NoError(t, err)
	require.Equal(t, "SIP", result.Protocol)
}

func TestDetectorFilePhysicalInterfacesShareConfiguredLimits(t *testing.T) {
	limits := Limits{MaxFlows: 2, MaxCacheEntries: 2, MaxSIPIPPairs: 2}
	d, err := NewWithDefaultSignaturesClock(limits, observationclock.NewReplay())
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	for index := uint32(1); index <= 8; index++ {
		scope := detectorFilePhysicalScope(t, index, true)
		packet := nativeScopeTLSPacket(t)
		packet.Metadata().Timestamp = time.Unix(100, 0)
		result, err := d.DetectScoped(scope, packet)
		require.NoError(t, err)
		require.Equal(t, "TLS", result.Protocol)
		sip := nativeScopeTCPPacket(t, 30001, 443, []byte("INVITE sip:a@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: bounded\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"))
		sip.Metadata().Timestamp = time.Unix(100, 0)
		result, err = d.DetectScoped(scope, sip)
		require.NoError(t, err)
		require.Equal(t, "SIP", result.Protocol)
		stats := d.Telemetry()
		require.LessOrEqual(t, stats.FlowEntries, uint64(limits.MaxFlows))
		require.LessOrEqual(t, stats.CacheEntries, uint64(limits.MaxCacheEntries))
		require.Equal(t, uint64(min(index, 2)), stats.SIPIPPairEntries)
	}
	require.Positive(t, d.Telemetry().SIPIPPairCapEvictions)
	require.NoError(t, d.ResetReplayAnalysis())
	require.Zero(t, d.Telemetry().FlowEntries)
	require.Zero(t, d.Telemetry().CacheEntries)
	require.Zero(t, d.Telemetry().SIPIPPairEntries)
}
