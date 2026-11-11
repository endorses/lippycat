//go:build processor || tap || all

package processor

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures/voip"
	"github.com/endorses/lippycat/internal/pkg/detectortelemetry"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
)

type sipTelemetrySignature struct {
	*voip.SIPSignature
}

func (*sipTelemetrySignature) SIPIPPairTelemetry() voip.SIPIPPairTelemetry {
	return voip.SIPIPPairTelemetry{Entries: 7, MaxEntries: 100, TTLEvictions: 2, CapEvictions: 3, PressureEpisodes: 5}
}

// Select the test provider ahead of the built-in SIP signature.
func (*sipTelemetrySignature) Priority() int { return 1000 }

func TestVirtualHunterDetectorLifecycle(t *testing.T) {
	// Isolate the real singleton lifecycle from other tests in this package.
	if os.Getenv("LIPPYCAT_DETECTOR_TELEMETRY_TEST") != t.Name() {
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.timeout=30s")
		cmd.Env = append(os.Environ(), "LIPPYCAT_DETECTOR_TELEMETRY_TEST="+t.Name())
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}
	require.Nil(t, detector.GetDefaultIfInitialized())

	p := &Processor{
		packetSource:         source.NewLocalSource(source.DefaultLocalSourceConfig()),
		config:               Config{ProcessorID: "tap", EnableDetection: false},
		sessionOutputManager: newSessionOutputManager(nil, nil),
	}
	for range 3 {
		got := p.SynthesizeVirtualHunter().GetStats().GetDetector()
		require.Nil(t, got, "an uninitialized detector is unavailable, not a measured zero")
		require.Nil(t, detector.GetDefaultIfInitialized(), "status reporting must not enable detection")
	}

	d := detector.InitDefault()
	t.Cleanup(d.Shutdown)
	zero := detectortelemetry.Snapshot(d)
	require.NotNil(t, zero.SipIpPairPressureEpisodes, "current source reports measured zero")
	require.Zero(t, zero.GetSipIpPairPressureEpisodes())
	d.RegisterSignature(&sipTelemetrySignature{SIPSignature: voip.NewSIPSignature()})
	got := detectortelemetry.Snapshot(d)
	require.NotNil(t, got)
	require.Equal(t, uint64(7), got.SipIpPairEntries)
	require.Equal(t, uint64(100), got.SipIpPairMaxEntries)
	require.Equal(t, uint64(2), got.SipIpPairTtlEvictions)
	require.Equal(t, uint64(3), got.SipIpPairCapEvictions)
	require.NotNil(t, got.SipIpPairPressureEpisodes)
	require.Equal(t, uint64(5), got.GetSipIpPairPressureEpisodes())
	require.Nil(t, p.SynthesizeVirtualHunter().GetStats().GetDetector(), "an unrelated global detector cannot supply this processor's measurements")
	owned, err := detector.NewScopedSet(detector.Limits{MaxFlows: 4, MaxCacheEntries: 4, MaxSIPIPPairs: 4}, nil)
	require.NoError(t, err)
	t.Cleanup(owned.Shutdown)
	p.detector = owned
	at := time.Unix(-100, 0)
	packet := enrichmentScopeBatch(t, []byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: telemetry\r\nContent-Length: 0\r\n\r\n"), at, at, "epoch").Envelopes[0].Packet()
	for _, domain := range []string{"a", "b"} {
		result, err := owned.Detect(domain, "epoch", true, at, packet)
		require.NoError(t, err)
		require.Equal(t, "SIP", result.Protocol)
	}
	got = p.SynthesizeVirtualHunter().GetStats().GetDetector()
	require.EqualValues(t, 2, got.SipIpPairEntries, "status reports the owned aggregate across namespaces")
	require.EqualValues(t, 4, got.SipIpPairMaxEntries, "the configured shared cap is not multiplied by namespace")
	require.Equal(t, detectortelemetry.Snapshot(owned), got, "status sampling neither advances nor retires owned state")
	require.Same(t, d, detector.GetDefaultIfInitialized())
}
