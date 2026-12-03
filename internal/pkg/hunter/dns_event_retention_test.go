//go:build hunter || all

package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestDNSEventRetentionRefusalReportsAnalysisWithoutPacketLoss(t *testing.T) {
	h, _ := eventCaptureAdmissionHunter(t)
	config := dnsEventConfigFixture()
	config.MaxRetainedBytes = 64 << 10
	config.MaxSessions = 1000
	require.NoError(t, config.Validate())
	h.config.DNSEvents = config
	h.dnsEventSelector = &dnsEventSelector{hunter: h}
	policy := h.config.EventAnalysis.Clone()
	dns := policy.EffectiveDNS()
	dns.Ports = []uint16{18053}
	policy.DNS = &dns
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 32})
	require.NoError(t, err)
	require.NoError(t, dispatcher.Start(h.ctx))
	runtime, err := eventanalysis.New(eventanalysis.Config{Policy: &policy, Dispatcher: dispatcher, DNS: config.parserConfig(h.dnsEventSelector), MaxReassemblyStreams: config.MaxSessions})
	require.NoError(t, err)
	h.eventRuntime = runtime
	t.Cleanup(func() { runtime.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	// Distinct live TCP generations retain their framing descriptors before any
	// DNS field is available. Pressure must preserve connection observations.
	for i := 0; i < 1000 && runtime.DNSRetentionStats().Rejected == 0; i++ {
		info, err := eventfixture.SSHSegment(true, layers.TCP{SrcPort: layers.TCPPort(42000 + i), DstPort: 18053, Seq: 100, SYN: true}, nil, time.Now())
		require.NoError(t, err)
		h.analyzeEventPacket(eventFixtureInActiveCapture(t, h, info))
	}
	retained := runtime.DNSRetentionStats()
	require.Positive(t, retained.Rejected)
	require.LessOrEqual(t, retained.Used, retained.Limit)
	status := h.statsCollector.ToProto(0)
	require.Equal(t, retained.Rejected, status.AnalysisLosses)
	require.Nil(t, status.DnsAnalysisLostOriginalRecords)
	require.Zero(t, h.statsCollector.GetDropped(), "resource refusals are analysis opportunities, not captured packet loss")
	runtime.Close()
	require.Zero(t, runtime.DNSRetentionStats().Used)
}
