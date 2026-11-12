package detector

import (
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestResetReplayAnalysisForgetsPriorPassAndPreservesTelemetry(t *testing.T) {
	clock := observationclock.NewReplay()
	d, err := NewWithConfigAndClock(Limits{MaxFlows: 1, MaxCacheEntries: 1, MaxSIPIPPairs: 1}, clock)
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	sip, err := voip.NewSIPSignatureWithLimit(1)
	require.NoError(t, err)
	d.RegisterSignature(sip)
	d.AdvanceObservation(time.Unix(10000, 0))
	for _, key := range []string{"evicted", "reused"} {
		d.cache.Set(key, &signatures.DetectionResult{Protocol: "old"})
		d.flows.GetOrCreate(key).SetState("old")
	}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		require.NotNil(t, sip.Detect(&signatures.DetectionContext{SrcIP: ip, DstIP: "192.0.2.3", Transport: "TCP", Payload: []byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: first-pass\r\nContent-Length: 0\r\n\r\n")}))
	}
	// A payload-free EF teardown is classified only through learned SIP IP pairs.
	buffer := gopacket.NewSerializeBuffer()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, TOS: 46 << 2, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 2), DstIP: net.IPv4(192, 0, 2, 3)}
	tcp := &layers.TCP{FIN: true}
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, ip, tcp))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	probe := &signatures.DetectionContext{SrcIP: "192.0.2.2", DstIP: "192.0.2.3", Transport: "TCP", Packet: packet}
	require.NotNil(t, sip.Detect(probe))
	before := d.Telemetry()
	require.Positive(t, before.FlowEvictions)
	require.Positive(t, before.CacheEvictions)
	require.Positive(t, before.SIPIPPairCapEvictions)
	require.NoError(t, d.ResetReplayAnalysis())
	require.True(t, clock.Now().IsZero())
	require.Nil(t, d.cache.Get("reused"))
	require.Nil(t, d.flows.Get("reused"))
	require.Nil(t, sip.Detect(probe), "a repeated endpoint pair must not inherit SIP promotion")
	after := d.Telemetry()
	before.CacheEntries, before.FlowEntries, before.SIPIPPairEntries = 0, 0, 0
	require.Equal(t, before, after, "reset clears gauges without inventing eviction or resetting cumulative counters")
	second := time.Unix(-100, 123)
	d.AdvanceObservation(second)
	require.Equal(t, second, clock.Now())
	flow := d.flows.GetOrCreate("reused")
	require.Equal(t, second, flow.FirstSeen)
	require.Nil(t, flow.GetState())
	d.AdvanceObservation(second.Add(-time.Second))
	require.Equal(t, second, clock.Now(), "backward records remain monotonic within the new pass")
}

func TestResetReplayAnalysisRejectsLiveTimelineWithoutClearingState(t *testing.T) {
	d, err := NewWithConfig(DefaultLimits())
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	d.flows.GetOrCreate("live").SetState("keep")
	require.Error(t, d.ResetReplayAnalysis())
	require.NotNil(t, d.flows.Get("live"))
}
