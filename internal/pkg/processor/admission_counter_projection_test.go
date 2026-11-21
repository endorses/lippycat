//go:build processor || tap || all

package processor

import (
	"context"
	"math"
	"path/filepath"
	"sync"
	"testing"
	"time"

	learnedpb "github.com/endorses/lippycat/api/gen/learnedrules"
	"github.com/endorses/lippycat/api/gen/management"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestAdmissionStoreCountersLocalSharedOwnerAndExactGauges(t *testing.T) {
	p, binding := mixedStatusProcessor(t)
	before := p.learnedRuleStore().Status()
	require.True(t, p.learnedRuleStore().Match(core.Packet{}, 0).Overflow)
	second := core.CloneBinding(binding)
	second.ID = "capacity-refused"
	require.ErrorIs(t, p.PublishLearnedBindings("diagnostic", []core.Binding{binding, second}), core.ErrCapacity)
	response, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
	require.NoError(t, err)
	media, learned := response.ProcessorStats.MediaRules, response.ProcessorStats.LearnedRules
	require.True(t, processorcount.ValidMetadata(learned.DiagnosticCounters))
	require.True(t, proto.Equal(media.DiagnosticCounters, learned.DiagnosticCounters))
	require.Equal(t, before.CounterEpoch, learned.DiagnosticCounters.CounterEpoch)
	require.EqualValues(t, 1, media.Rules)
	require.EqualValues(t, 2, learned.Bindings)
	require.EqualValues(t, 1, media.CandidateOverflows)
	require.EqualValues(t, 1, learned.CandidateOverflows)
	require.EqualValues(t, 1, media.CapacityRejections)
	require.EqualValues(t, 1, learned.CapacityRejections)
	require.Equal(t, before.Sequence, learned.Sequence)
	require.Equal(t, before.Session.Generation, learned.Generation)
	require.False(t, learned.DiagnosticCounters.CountersSaturated)
	learned.DiagnosticCounters.CounterEpoch = "caller-mutated"
	require.Equal(t, before.CounterEpoch, p.learnedRulesStatusProto().DiagnosticCounters.CounterEpoch)
}

func TestAdmissionStoreCountersSourceApplicationStatusAndTopology(t *testing.T) {
	p, _ := mixedStatusProcessor(t)
	store := p.learnedRuleStore()
	_, _, err := p.hunterManager.Register("hunter-a", "host", nil, nil)
	require.NoError(t, err)
	service, err := learnedwire.NewService(store, learnedwire.Limits{MaxMessageBytes: 1 << 20, MaxSnapshotBytes: 32 << 20, MaxRules: 2}, 2, func(context.Context, string) error { return nil })
	require.NoError(t, err)
	p.mediaControl.genericService = service
	var capabilities []*learnedpb.LearnedCapability
	for _, adapter := range store.Configuration().Registry.Adapters() {
		c := &learnedpb.LearnedCapability{AdapterId: adapter.ID, ContextVersion: adapter.Version, EndpointSelectorVersions: []uint32{1}, EvidenceVersions: []uint32{1}}
		for _, q := range adapter.Qualifiers {
			c.Qualifiers = append(c.Qualifiers, &learnedpb.LearnedQualifier{Id: q.ID, Version: q.Version})
		}
		capabilities = append(capabilities, c)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	stream := &statusLearnedStream{ctx: ctx, updates: make(chan *learnedpb.LearnedRuleUpdate, 4)}
	go func() {
		done <- service.SubscribeLearnedRules(&learnedpb.LearnedRuleRequest{ProtocolVersion: 1, HunterId: "hunter-a", ProcessorId: "status", Capabilities: capabilities}, stream)
	}()
	join := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			require.Error(t, err)
		case <-time.After(5 * time.Second):
			t.Error("application subscription failed to join")
		}
	})
	t.Cleanup(join)
	var update *learnedpb.LearnedRuleUpdate
	select {
	case update = <-stream.updates:
	case <-time.After(5 * time.Second):
		t.Fatal("application subscription did not publish its snapshot")
	}
	require.Nil(t, p.remoteLearnedRuleStatus("hunter-a").DiagnosticCounters, "publisher owner cannot qualify missing source report")
	for _, state := range []string{"zero", "maximum", "overflow", "future", "empty", "absent"} {
		t.Run(state, func(t *testing.T) {
			metadata := &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "source-store", CountersSaturated: state == "overflow"}
			if state == "future" {
				metadata.Version = 99
			}
			if state == "empty" {
				metadata.CounterEpoch = ""
			}
			if state == "absent" {
				metadata = nil
			}
			count := uint64(0)
			if state != "zero" {
				count = math.MaxUint64
			}
			application := &learnedpb.LearnedRuleApplication{HunterId: "hunter-a", SubscriptionId: update.SubscriptionId, Session: update.Session, AppliedRevision: update.Revision, Synchronized: true, ActiveBindings: 2, ActiveSelectors: 2, RetainedBytes: 1234, Expired: count, StaleUpdates: count, Resyncs: count, CandidateOverflows: count, CapacityRejections: count, DiagnosticCounters: metadata, AdapterApplications: []*learnedpb.LearnedAdapterApplication{{AdapterId: "diagnostic", ContextVersion: 1, ActiveBindings: 1, ActiveSelectors: 1}, {AdapterId: "voip", ContextVersion: 1, ActiveBindings: 1, ActiveSelectors: 1}}}
			for range 2 {
				_, err := service.ReportLearnedRuleStatus(t.Context(), application)
				require.NoError(t, err)
			}
			response, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: "hunter-a"})
			require.NoError(t, err)
			topology, err := p.GetTopology(t.Context(), &management.TopologyRequest{})
			require.NoError(t, err)
			for _, hunters := range [][]*management.ConnectedHunter{response.Hunters, topology.Processor.Hunters} {
				require.Len(t, hunters, 1)
				h := hunters[0]
				require.False(t, h.GetSourceStatsReported(), "control report does not fabricate source heartbeat")
				require.Empty(t, h.Stats.CounterEpoch)
				require.Nil(t, h.Stats.CountersSaturated)
				media, learned := h.Stats.MediaRules, h.Stats.LearnedRules
				require.True(t, proto.Equal(metadata, learned.DiagnosticCounters))
				require.True(t, proto.Equal(metadata, media.DiagnosticCounters))
				require.Equal(t, count, learned.Expired)
				require.Equal(t, count, media.Expired)
				require.Equal(t, count, learned.StaleUpdates)
				require.Equal(t, count, media.StaleUpdates)
				require.Equal(t, count, learned.Resyncs)
				require.Equal(t, count, media.Resyncs)
				require.Equal(t, count, learned.CandidateOverflows)
				require.Equal(t, count, media.CandidateOverflows)
				require.Equal(t, count, learned.CapacityRejections)
				require.Equal(t, count, media.CapacityRejections)
				require.True(t, learned.Ready)
				require.True(t, learned.ApplicationReported)
				require.EqualValues(t, 2, learned.Bindings)
				require.EqualValues(t, 1, media.Rules)
				if learned.DiagnosticCounters != nil {
					learned.DiagnosticCounters.CounterEpoch = "consumer-mutated"
				}
			}
			require.True(t, proto.Equal(metadata, p.remoteLearnedRuleStatus("hunter-a").DiagnosticCounters))
			forged := proto.Clone(application).(*learnedpb.LearnedRuleApplication)
			forged.Session.Generation++
			_, err = service.ReportLearnedRuleStatus(t.Context(), forged)
			require.Equal(t, codes.FailedPrecondition, status.Code(err), "diagnostic metadata never substitutes for session authority")
		})
	}
}

type metadataCounterProvider struct{ store *mediaadmission.MetadataStore }

func (p metadataCounterProvider) Status() mediaadmission.Snapshot {
	return mediaadmission.Snapshot{Metadata: p.store.Stats()}
}

func TestAdmissionMetadataCountersNativeStatusAndTopology(t *testing.T) {
	store, err := mediaadmission.NewMetadataStore(mediaadmission.DefaultConfig())
	require.NoError(t, err)
	epoch := store.Stats().CounterEpoch
	require.Error(t, store.Observe(mediaadmission.DialogKey{}, nil, time.Now()))
	require.ErrorIs(t, store.ReserveSelectedDerivation(mediaadmission.SelectedDerivationUsage{}, mediaadmission.SelectedDerivationUsage{Contexts: math.MaxInt}), mediaadmission.ErrCapacity)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{filepath.Join(t.TempDir(), "unopened.pcap")}, AdmissionStatus: metadataCounterProvider{store}})
	t.Cleanup(func() { require.Error(t, local.Start(t.Context())) })
	p, err := newTestProcessor(t, Config{ProcessorID: "native-metadata", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	p.SetPacketSource(local)
	response, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
	require.NoError(t, err)
	topology, err := p.GetTopology(t.Context(), &management.TopologyRequest{})
	require.NoError(t, err)
	for _, h := range []*management.ConnectedHunter{p.SynthesizeVirtualHunter(), response.Hunters[0], topology.Processor.Hunters[0]} {
		got := h.Stats.RtpEbpf
		require.True(t, processorcount.ValidMetadata(got.MetadataCounters))
		require.Equal(t, epoch, got.MetadataCounters.CounterEpoch)
		require.NotEqual(t, h.Stats.CounterEpoch, epoch)
		require.False(t, h.Stats.GetCountersSaturated())
		require.EqualValues(t, 1, got.MetadataRejected)
		require.EqualValues(t, 1, got.MetadataSelectedRejected)
		require.Zero(t, got.PendingDialogs)
		require.Zero(t, got.PendingBytes)
		require.False(t, got.MetadataCounters.CountersSaturated)
		got.MetadataCounters.CounterEpoch = "consumer-mutated"
	}
	store.Clear()
	require.Equal(t, epoch, p.SynthesizeVirtualHunter().Stats.RtpEbpf.MetadataCounters.CounterEpoch)
	require.EqualValues(t, 1, p.SynthesizeVirtualHunter().Stats.RtpEbpf.MetadataSelectedRejected)
}
