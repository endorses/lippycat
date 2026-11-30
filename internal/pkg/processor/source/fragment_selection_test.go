package source

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	voiprules "github.com/endorses/lippycat/internal/pkg/voip/learnedrules"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func fragmentSelectionGroup(t *testing.T, first, last time.Time, known bool) *packetview.FragmentOriginals {
	t.Helper()
	group, err := packetview.NewFragmentOriginals([]packetview.FragmentRecord{
		{Data: []byte{1}, Capture: gopacket.CaptureInfo{Timestamp: first, CaptureLength: 1, Length: 1}, PhysicalOrdinal: 5, TimestampKnown: known},
		{Data: []byte{2}, Capture: gopacket.CaptureInfo{Timestamp: last, CaptureLength: 1, Length: 1}, PhysicalOrdinal: 7, TimestampKnown: true},
	})
	require.NoError(t, err)
	return group
}

type fragmentMediaValidator struct {
	*sourcePolicyResolver
	proof      []byte
	start, end time.Time
}

func (v *fragmentMediaValidator) ValidateMediaProof(packet gopacket.Packet, iface string, proof []byte, at time.Time) bool {
	return packet.TransportLayer() != nil && iface == "media" && bytes.Equal(proof, v.proof) && !at.Before(v.start) && at.Before(v.end)
}

func TestTapLegacyGrantRequiresEveryPhysicalFragmentTime(t *testing.T) {
	info := sourcePolicyPacket(t, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}, 45000)
	at := info.Packet.Metadata().Timestamp
	remote := &fragmentMediaValidator{sourcePolicyResolver: &sourcePolicyResolver{active: true, proof: capturepolicy.RemoteCallAssociation{CallID: "owned", CaptureSelectionProof: []byte("captured proof")}}, proof: []byte("captured proof"), start: at.Add(-time.Second), end: at.Add(time.Second)}
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "voip"})
	t.Cleanup(s.radiusProcessor.Close)
	require.NoError(t, s.SetCapturePolicies(capturepolicy.CapturePolicies{Signalling: capturepolicy.SignallingNone, Media: capturepolicy.MediaProcessor}, remote))
	for _, tc := range []struct {
		name         string
		first        time.Time
		known, allow bool
	}{
		{"at start", remote.start, true, true}, {"before start", remote.start.Add(-1), true, false}, {"at end", remote.end, true, false}, {"missing", remote.start, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info.FragmentOriginals = fragmentSelectionGroup(t, tc.first, at, tc.known)
			handled, candidate := s.policyPacket(info, nil)
			require.True(t, handled)
			require.NotNil(t, candidate)
			env, err := s.normalizeObservedLocalPacket(candidate.packet, info)
			require.NoError(t, err)
			defer env.ReleaseForwardingPayload()
			require.Equal(t, tc.allow, candidate.check(env))
		})
	}
}

func TestTapLearnedFragmentAuthorityAndIndependentDirectSurvival(t *testing.T) {
	for _, tc := range []struct {
		name                                string
		protected, direct, cover, validator bool
	}{
		{"covered protected", true, false, true, true}, {"outside protected", true, false, false, true},
		{"independent protected", true, true, false, true}, {"missing validator", true, false, true, false},
		{"covered ordinary", false, false, true, false}, {"outside ordinary", false, false, false, false}, {"independent ordinary", false, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := sourcePolicyPacket(t, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}, 45000)
			at := info.Packet.Metadata().Timestamp
			first := at.Add(-time.Second)
			if !tc.cover {
				first = at.Add(time.Second)
			}
			info.FragmentOriginals = fragmentSelectionGroup(t, first, at, true)
			registry, err := core.NewRegistry(voiprules.Adapter())
			require.NoError(t, err)
			runtime, err := core.NewRuntime(core.Config{ProcessorID: "central", HunterID: "tap-local", Domains: []core.DomainID{0}, Registry: registry, Clock: offlinePolicyClock{at},
				MaxRules: 4, MaxBytes: 8192, MaxEndpoints: 4, MaxEndpointsPerRule: 1, MaxSubscribers: 2, SubscriptionBuffer: 2, MaxLifetime: time.Minute, SupportedProtocols: []core.Protocol{core.UDP}}, map[string]core.DomainID{"media": 0}, 4, nil)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, runtime.Store.Close()) })
			session := core.Session{ProcessorID: "central", Generation: 1}
			control, err := runtime.Store.StartSession("central", session)
			require.NoError(t, err)
			rule := mediarules.Rule{ID: "first", Session: session, Revision: 1, Scope: []mediarules.Scope{{HunterID: "tap-local"}},
				Call:      mediarules.CallAssociation{CallID: "call", Lifetime: callregistry.Lifetime{Session: 1, Generation: 1}, SelectionRevision: 1, FilterIDs: []string{"inherited"}},
				Endpoints: []mediarules.Endpoint{{Key: mediaadmission.EndpointKey{Addr: netip.MustParseAddr("192.0.2.2"), Port: 45000}, Kind: mediarules.RTP}},
				NotBefore: at.Add(-time.Second), ExpiresAt: at.Add(time.Second)}
			if tc.protected {
				rule.CaptureSignature = []byte("fixture signature")
				rule.Call.CapturePolicyRevision = 1
				rule.Call.SelectionGrants = []mediarules.SelectionRef{{ID: "grant", Revision: 1}}
			}
			binding := mediarules.ToBinding(rule)
			require.NoError(t, runtime.Store.ApplySnapshot(control, 1, []core.Binding{binding}))
			remote := &sourcePolicyResolver{active: true, proof: capturepolicy.RemoteCallAssociation{CallID: "call", InheritedFilterIDs: []string{"inherited"}}}
			var resolver capturepolicy.RemoteMediaResolver = remote
			if tc.validator {
				resolver = &fragmentMediaValidator{sourcePolicyResolver: remote, proof: binding.Proof, start: rule.NotBefore, end: rule.ExpiresAt}
			}
			s := NewLocalSource(LocalSourceConfig{ProcessorID: "tap", ProtocolMode: "voip", OfflineFiles: []string{"media"}, BatchSize: 1, BatchBuffer: 1})
			t.Cleanup(s.radiusProcessor.Close)
			s.ctx = t.Context()
			filter := &queuedSelectionFilter{direct: tc.direct, active: capturepolicy.FilterSelectionProof{"first": {1}}}
			s.SetApplicationFilter(filter)
			require.NoError(t, s.SetCapturePolicies(capturepolicy.CapturePolicies{Signalling: capturepolicy.SignallingNone, Media: capturepolicy.MediaProcessor}, resolver))
			require.NoError(t, s.SetLearnedRuntime(runtime, func(e *pipeline.PacketEnvelope) bool { return e.CaptureTime.Equal(at) }, func() ([]byte, error) { return []byte("current policy"), nil }))
			s.processCapturedPacket(info, nil)
			if !tc.direct && (!tc.cover || tc.protected && !tc.validator) {
				require.Empty(t, s.Batches())
				return
			}
			require.Len(t, s.Batches(), 1)
			batch := <-s.Batches()
			defer batch.RunAfterProcess()
			batch.RunBeforeProcess()
			require.Len(t, batch.Envelopes, 1)
			e := batch.Envelopes[0]
			require.Same(t, info.FragmentOriginals, e.FragmentOriginals)
			if !tc.direct {
				require.NotNil(t, e.LearnedCaptureEvidence)
				require.Equal(t, []string{"inherited"}, e.InheritedMatchedFilterIDs)
				return
			}
			require.True(t, e.CallLifecycleRejected)
			require.False(t, e.HasCaptureEvidence())
			require.Nil(t, e.Metadata)
			require.Empty(t, e.InheritedMatchedFilterIDs)
			require.Equal(t, []string{"first"}, e.MatchedFilterIDs)
		})
	}
}
