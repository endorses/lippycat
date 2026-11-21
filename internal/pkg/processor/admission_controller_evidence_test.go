//go:build all

package processor

import (
	"context"
	"math"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type admissionCounterBackend struct{}

func (admissionCounterBackend) ListEndpoints(context.Context, mediaadmission.DomainID) ([]mediaadmission.EndpointKey, error) {
	return nil, nil
}
func (admissionCounterBackend) PutEndpoint(context.Context, mediaadmission.EndpointKey) error {
	return nil
}
func (admissionCounterBackend) DeleteEndpoint(context.Context, mediaadmission.EndpointKey) error {
	return nil
}
func (admissionCounterBackend) SetControl(context.Context, mediaadmission.DomainID, mediaadmission.Control) error {
	return nil
}

type admissionControlEvidenceProvider struct {
	session  *admissionintegration.Session
	evidence mediaadmission.EvidenceStats
}

func (p *admissionControlEvidenceProvider) Status() mediaadmission.Snapshot {
	s := p.session.Status()
	s.Evidence = p.evidence
	return s
}

func TestAdmissionControlEvidenceActualCollectorHeartbeatAndNativePublication(t *testing.T) {
	cfg := mediaadmission.DefaultConfig()
	cfg.Enabled = true
	c, err := mediaadmission.NewController(t.Context(), cfg, admissionCounterBackend{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c.Close(t.Context())) })
	provider := &admissionControlEvidenceProvider{session: &admissionintegration.Session{Config: cfg, Controller: c}}
	collector := hunterstats.New()
	collector.SetMediaAdmissionProvider(provider)
	initial := collector.ToProto(0)
	require.True(t, processorcount.ValidMetadata(initial.RtpEbpf.Scopes[0].ControllerCounters))
	require.Nil(t, initial.RtpEbpf.EvidenceCounters, "an absent reader does not claim measured zero")
	require.ErrorIs(t, c.UpdateOwner(t.Context(), 0, mediaadmission.OwnerID{}, nil), mediaadmission.ErrStaleOwner)
	require.Error(t, c.MarkUnsynchronized(0, nil))
	require.NoError(t, c.ReplaceDesired(t.Context(), 0, nil))
	provider.evidence = mediaadmission.EvidenceStats{CounterEpoch: "reader", Received: math.MaxUint64, Overwritten: 5, Malformed: 7, ReadErrors: 11, CountersSaturated: true, Retained: 2, Capacity: 3, SampleEvery: 7, KernelLost: 13, ClockReadErrors: 17}
	producer := collector.ToProto(0)
	want := proto.Clone(producer.RtpEbpf).(*management.MediaAdmissionStatus)
	require.Equal(t, initial.CounterEpoch, producer.CounterEpoch)
	require.False(t, producer.GetCountersSaturated(), "admission outcomes are not source packet losses")
	require.EqualValues(t, 1, want.Scopes[0].StaleUpdates)
	require.EqualValues(t, 1, want.Scopes[0].UpdateErrors)
	require.EqualValues(t, 1, want.Scopes[0].Recoveries)
	require.False(t, want.Scopes[0].ControllerCounters.CountersSaturated)
	require.Equal(t, initial.RtpEbpf.Scopes[0].ControllerCounters.CounterEpoch, want.Scopes[0].ControllerCounters.CounterEpoch)

	p, err := newTestProcessor(t, Config{ProcessorID: "admission-counters", ListenAddr: "127.0.0.1:0"})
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
				require.True(t, proto.Equal(want, hunter.Stats.RtpEbpf), "%s retains independent snapshots without adding repeated reports", hunter.HunterId)
				require.False(t, hunter.Stats.GetCountersSaturated())
				require.NotEqual(t, hunter.Stats.CounterEpoch, want.EvidenceCounters.CounterEpoch)
				require.NotEqual(t, hunter.Stats.CounterEpoch, want.Scopes[0].ControllerCounters.CounterEpoch)
				hunter.Stats.RtpEbpf.EvidenceCounters.CounterEpoch = "consumer-mutated"
				hunter.Stats.RtpEbpf.Scopes[0].ControllerCounters.CounterEpoch = "consumer-mutated"
			}
		}
	}
	check()
	producer.RtpEbpf.EvidenceCounters.CounterEpoch = "producer-mutated"
	producer.RtpEbpf.Scopes[0].ControllerCounters.CounterEpoch = "producer-mutated"
	check()
	// Health-only reports retain the detached observation; an explicit old or
	// unavailable stats snapshot clears both new owners without borrowing native ones.
	p.hunterManager.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_ERROR, nil)
	check()
	p.hunterManager.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{RtpEbpf: &management.MediaAdmissionStatus{Enabled: true, Scopes: []*management.MediaAdmissionScope{{Domain: 0}}}})
	legacy := p.hunterManager.AdmissionStatus("edge")
	require.Nil(t, legacy.EvidenceCounters)
	require.Nil(t, legacy.Scopes[0].ControllerCounters)
	require.Equal(t, "reader", p.SynthesizeVirtualHunter().Stats.RtpEbpf.EvidenceCounters.CounterEpoch)
	collector.SetMediaAdmissionProvider(nil)
	disabled := collector.ToProto(0).RtpEbpf
	require.Nil(t, disabled.EvidenceCounters)
	require.Nil(t, disabled.Scopes[0].ControllerCounters)
	require.False(t, disabled.Enabled)
}
