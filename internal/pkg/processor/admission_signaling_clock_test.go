//go:build all

package processor

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/sip"
	voipadmission "github.com/endorses/lippycat/internal/pkg/voip/admission"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type signalingClockCounterProvider struct {
	session *admissionintegration.Session
	clock   mediaadmission.EvidenceStats
}

func (p signalingClockCounterProvider) Status() mediaadmission.Snapshot {
	s := p.session.Status()
	s.Evidence = p.clock
	return s
}

func TestSignalingClockOwnersCollectorReceiverAndNativePublication(t *testing.T) {
	cfg := mediaadmission.DefaultConfig()
	cfg.Enabled, cfg.RetryInterval = true, time.Hour
	c, err := mediaadmission.NewController(t.Context(), cfg, admissionCounterBackend{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c.Close(t.Context())) })
	store, err := mediaadmission.NewMetadataStore(cfg)
	require.NoError(t, err)
	registry := callregistry.New(callregistry.Config{MaxCalls: 10, MaxEndpointsPerCall: 64, MaxEndpointAssociations: 256})
	t.Cleanup(registry.Close)
	bridge, err := voipadmission.New(voipadmission.Config{Limits: cfg, Registry: registry, Controller: c, Metadata: store})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, bridge.Close()) })
	provider := signalingClockCounterProvider{session: &admissionintegration.Session{Config: cfg, Controller: c}, clock: mediaadmission.EvidenceStats{ClockCounterEpoch: "clock", ClockReadErrors: 7, Incomplete: true}}
	collector := hunterstats.New()
	collector.SetMediaAdmissionProvider(provider)
	_ = bridge.Stats()
	initial := collector.ToProto(0)
	require.True(t, processorcount.ValidMetadata(initial.RtpEbpf.ClockCounters))
	require.True(t, processorcount.ValidMetadata(initial.RtpEbpf.Scopes[0].Uncertainty.DiagnosticCounters))
	packet := &pipeline.PacketEnvelope{Source: pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, InterfaceName: "eth0"}}
	for _, raw := range []string{
		"SIP/2.0 183 Progress\r\nCall-ID: private-call\r\nCSeq: 1 INVITE\r\nCSeq: 01 INVITE\r\nRSeq: 7\r\nRSeq: 9\r\nContent-Length: 0\r\n\r\n",
		"SIP/2.0 183 Progress\r\nCall-ID: private-call\r\nCSeq: 1 INVITE\r\nRSeq: abc\r\nRAck: abc\r\nContent-Length: 0\r\n\r\n",
	} {
		event, err := sip.Parse([]byte(raw), sip.ParseOptions{})
		require.NoError(t, err)
		require.NoError(t, bridge.ObserveValidated(pipeline.SIPResultFromEvent(event, packet)))
	}
	_ = bridge.Stats()
	producer := collector.ToProto(0)
	want := proto.Clone(producer.RtpEbpf).(*management.MediaAdmissionStatus)
	u := want.Scopes[0].Uncertainty
	require.Equal(t, []uint64{1, 1, 1, 1, 0}, []uint64{u.IdenticalDuplicates, u.ConflictingDuplicates, u.MalformedRseq, u.MalformedRack, u.ReplayUnrecorded})
	require.EqualValues(t, 7, want.EvidenceClockReadErrors)
	require.False(t, producer.GetCountersSaturated())
	require.Equal(t, initial.CounterEpoch, producer.CounterEpoch)
	require.NotContains(t, want.String(), "private-call")
	p, err := newTestProcessor(t, Config{ProcessorID: "signaling-clock-counters", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	_, _, err = p.hunterManager.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{filepath.Join(t.TempDir(), "unopened.pcap")}, AdmissionStatus: provider})
	t.Cleanup(func() { require.Error(t, local.Start(t.Context())) })
	p.SetPacketSource(local)
	for range 2 {
		p.hunterManager.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, producer)
	}
	check := func() {
		t.Helper()
		response, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
		require.NoError(t, err)
		topology, err := p.GetTopology(t.Context(), &management.TopologyRequest{})
		require.NoError(t, err)
		for i, hunters := range [][]*management.ConnectedHunter{response.Hunters, topology.Processor.Hunters, {p.SynthesizeVirtualHunter()}} {
			require.NotEmpty(t, hunters)
			foundEdge := false
			for _, hunter := range hunters {
				foundEdge = foundEdge || hunter.HunterId == "edge"
				require.True(t, proto.Equal(want, hunter.Stats.RtpEbpf), "%s preserves owner metadata without adding repeated reports", hunter.HunterId)
				require.False(t, hunter.Stats.GetCountersSaturated())
				hunter.Stats.RtpEbpf.ClockCounters.CounterEpoch = "consumer-mutated"
				hunter.Stats.RtpEbpf.Scopes[0].Uncertainty.DiagnosticCounters.CounterEpoch = "consumer-mutated"
			}
			if i < 2 {
				require.True(t, foundEdge, "receiver projection must include the registered hunter")
			}
		}
	}
	check()
	producer.RtpEbpf.ClockCounters.CounterEpoch = "producer-mutated"
	producer.RtpEbpf.Scopes[0].Uncertainty.DiagnosticCounters.CounterEpoch = "producer-mutated"
	check()
	p.hunterManager.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_ERROR, nil)
	check()
	p.hunterManager.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{RtpEbpf: &management.MediaAdmissionStatus{Enabled: true, Scopes: []*management.MediaAdmissionScope{{Uncertainty: &management.MediaAdmissionUncertainty{}}}}})
	legacy := p.hunterManager.AdmissionStatus("edge")
	require.Nil(t, legacy.ClockCounters)
	require.Nil(t, legacy.Scopes[0].Uncertainty.DiagnosticCounters)
	require.NoError(t, bridge.Close())
	final := collector.ToProto(0).RtpEbpf
	require.True(t, proto.Equal(want.Scopes[0].Uncertainty.DiagnosticCounters, final.Scopes[0].Uncertainty.DiagnosticCounters))
	require.EqualValues(t, 1, final.Scopes[0].Uncertainty.IdenticalDuplicates)
	require.Zero(t, final.Scopes[0].Uncertainty.ReplayGuards)
	require.Zero(t, final.Scopes[0].Uncertainty.ReplayGuardBytes)
}
