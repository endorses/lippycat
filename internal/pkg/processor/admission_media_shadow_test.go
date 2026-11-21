//go:build all

package processor

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type mediaShadowCounterProvider struct {
	diagnostics *mediaadmission.Diagnostics
	shadow      *mediaadmission.ShadowCorrelator
	at          time.Time
}

func (p mediaShadowCounterProvider) Status() mediaadmission.Snapshot {
	return mediaadmission.Snapshot{Enabled: true, Media: p.diagnostics.Snapshot(p.at), Shadow: p.shadow.Snapshot()}
}

func TestMediaShadowActualOwnersCollectorHeartbeatAndNativePublication(t *testing.T) {
	now := time.Unix(100, 0)
	d := mediaadmission.NewDiagnostics(1, time.Second)
	c := mediaadmission.NewShadowCorrelator(1, 1, 100)
	owner := mediaadmission.OwnerID{Session: 1, Generation: 1, Label: "private-owner"}
	other := mediaadmission.OwnerID{Session: 1, Generation: 2}
	provider := mediaShadowCounterProvider{d, c, now.Add(3 * time.Second)}
	collector := hunterstats.New()
	collector.SetMediaAdmissionProvider(provider)
	initial := collector.ToProto(0)
	require.True(t, processorcount.ValidMetadata(initial.RtpEbpf.MediaDiagnosticCounters))
	require.True(t, processorcount.ValidMetadata(initial.RtpEbpf.ShadowCounters))
	require.NotEqual(t, initial.RtpEbpf.MediaDiagnosticCounters.CounterEpoch, initial.RtpEbpf.ShadowCounters.CounterEpoch)
	d.Selection(owner, 0, true, true, now)
	d.Selection(other, 0, true, true, now)
	require.Len(t, d.MissingAlerts(now.Add(2*time.Second)), 1)
	d.AttributionUnavailable()
	require.Empty(t, d.MissingAlerts(now.Add(4*time.Second)), "lost attribution cannot establish missing-media certainty")
	d.Attributed(owner)
	c.Selection(owner, 0, 20)
	c.Expectation(owner, 0, true, true, 1, 30, 3)
	frame := []byte{1, 2, 3, 4, 5}
	sample := mediaadmission.ShadowSample{SampleEvery: 1, Generation: 3, EventMonotonicNS: 40, Length: 5, IdentityLength: 5}
	copy(sample.Identity[:], frame)
	c.Sample(sample, 45)
	c.Observed(0, frame, 46)
	c.Attributed(owner, 0, frame, 47)
	c.Advance(300)
	c.Selection(other, 0, 20) // Actual owner-capacity refusal, not a packet loss.
	producer := collector.ToProto(0)
	want := proto.Clone(producer.RtpEbpf).(*management.MediaAdmissionStatus)
	require.Equal(t, []uint64{1, 1, 1, 1}, []uint64{want.AttributedMediaPackets, want.DiagnosticTrackingRejected, want.MissingMediaAlerts, want.DiagnosticAttributionDropped})
	require.EqualValues(t, 1, want.SampledRejectedAfterPublication)
	require.EqualValues(t, 1, want.CorrelationTrackingRejected)
	require.EqualValues(t, 0, want.CorrelationPending)
	require.EqualValues(t, 0, want.DiagnosticObservationUncertain)
	require.False(t, want.MediaDiagnosticCounters.CountersSaturated)
	require.False(t, want.ShadowCounters.CountersSaturated)
	require.False(t, producer.GetCountersSaturated())
	require.Equal(t, initial.CounterEpoch, producer.CounterEpoch)
	require.NotContains(t, want.String(), owner.Label)

	p, err := newTestProcessor(t, Config{ProcessorID: "media-shadow-counters", ListenAddr: "127.0.0.1:0"})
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
		for _, hunters := range [][]*management.ConnectedHunter{response.Hunters, topology.Processor.Hunters, {p.SynthesizeVirtualHunter()}} {
			require.NotEmpty(t, hunters)
			for _, hunter := range hunters {
				require.True(t, proto.Equal(want, hunter.Stats.RtpEbpf), "%s retains the owner snapshot without adding reports", hunter.HunterId)
				require.False(t, hunter.Stats.GetCountersSaturated())
				hunter.Stats.RtpEbpf.MediaDiagnosticCounters.CounterEpoch = "consumer-mutated"
				hunter.Stats.RtpEbpf.ShadowCounters.CounterEpoch = "consumer-mutated"
			}
		}
	}
	check()
	producer.RtpEbpf.MediaDiagnosticCounters.CounterEpoch = "producer-mutated"
	producer.RtpEbpf.ShadowCounters.CounterEpoch = "producer-mutated"
	check()
	p.hunterManager.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_ERROR, nil)
	check()
	p.hunterManager.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{RtpEbpf: &management.MediaAdmissionStatus{Enabled: true}})
	legacy := p.hunterManager.AdmissionStatus("edge")
	require.Nil(t, legacy.MediaDiagnosticCounters)
	require.Nil(t, legacy.ShadowCounters)
	require.Equal(t, want.ShadowCounters.CounterEpoch, p.SynthesizeVirtualHunter().Stats.RtpEbpf.ShadowCounters.CounterEpoch)
	d.Finalized(owner)
	c.Finalized(owner, 400)
	c.Advance(701)
	final := collector.ToProto(0).RtpEbpf
	require.Equal(t, want.MediaDiagnosticCounters.CounterEpoch, final.MediaDiagnosticCounters.CounterEpoch)
	require.Equal(t, want.ShadowCounters.CounterEpoch, final.ShadowCounters.CounterEpoch)
	require.Zero(t, final.DiagnosticCalls)
	require.EqualValues(t, 1, final.SampledRejectedAfterPublication)
	collector.SetMediaAdmissionProvider(nil)
	disabled := collector.ToProto(0).RtpEbpf
	require.Nil(t, disabled.MediaDiagnosticCounters)
	require.Nil(t, disabled.ShadowCounters)
}
