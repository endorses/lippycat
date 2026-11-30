package source

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/endorses/lippycat/internal/pkg/learnedrules/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	voiprules "github.com/endorses/lippycat/internal/pkg/voip/learnedrules"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestAllLocalAppendPathsKeepExactCapturePolicyGroups(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{BatchSize: 10, BatchTimeout: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	s.ctx = ctx
	input := make(chan capture.PacketInfo, 1)
	injected := make(chan InjectedPacket, 1)
	s.SetTCPInjectionChannel(injected)
	done := make(chan struct{})
	go func() { s.batchingWorker(input); close(done) }()
	defer func() { cancel(); <-done }()
	first := convertPacketInfo(buildTCPPacket(t, 1))
	policy := []byte("signed-policy-a")
	s.appendPolicyPacket(&policyCapture{packet: first, signedCapturePolicy: policy}, nil)
	policy[0] = 'x'
	input <- buildTCPPacket(t, 2)
	one := <-s.Batches()
	require.Equal(t, []byte("signed-policy-a"), one.SignedCapturePolicy)
	require.Len(t, one.Envelopes, 1)
	require.Eventually(t, func() bool { s.batchMu.Lock(); defer s.batchMu.Unlock(); return len(s.currentBatch) == 1 }, time.Second, time.Millisecond)
	var completed atomic.Bool
	injected <- InjectedPacket{PacketInfo: buildTCPPacket(t, 3), AfterProcess: func() { completed.Store(true) }}
	require.Eventually(t, func() bool { s.batchMu.Lock(); defer s.batchMu.Unlock(); return len(s.currentBatch) == 2 }, time.Second, time.Millisecond)
	s.appendPolicyPacket(&policyCapture{packet: convertPacketInfo(buildTCPPacket(t, 4)), signedCapturePolicy: []byte("signed-policy-b")}, nil)
	ordinary := <-s.Batches()
	require.Empty(t, ordinary.SignedCapturePolicy)
	require.Len(t, ordinary.Envelopes, 2)
	require.False(t, completed.Load())
	require.Empty(t, one.AfterProcess)
	ordinary.RunAfterProcess()
	require.True(t, completed.Load())
	s.sendBatch()
	last := <-s.Batches()
	require.Equal(t, []byte("signed-policy-b"), last.SignedCapturePolicy)
	require.Len(t, last.Envelopes, 1)
	require.Empty(t, last.AfterProcess)
}

type learnedPublicationResolver struct {
	sourcePolicyResolver
	store  *core.Store
	before func()
	after  func()
}

func (r *learnedPublicationResolver) ResolveMedia(packet gopacket.Packet, _ string) (capturepolicy.RemoteCallAssociation, bool) {
	if f := r.before; f != nil {
		r.before = nil
		f()
	}
	facts, ok := core.PacketFacts(packet, 0)
	if !ok {
		return capturepolicy.RemoteCallAssociation{}, false
	}
	resolved := voiprules.ResolvePacket(r.store, facts, 4)
	if f := r.after; f != nil {
		r.after = nil
		f()
	}
	if !resolved.Resolved {
		return capturepolicy.RemoteCallAssociation{}, false
	}
	return capturepolicy.RemoteCallAssociation{CallID: resolved.Call.CallID, Lifetime: resolved.Call.Lifetime, SelectionRevision: resolved.Call.SelectionRevision, InheritedFilterIDs: resolved.Call.FilterIDs}, true
}

func TestTapMixedLearnedCallAndReferencesUseSamePublication(t *testing.T) {
	for _, update := range []string{"between capture and owner", "between owner and final admission", "stable"} {
		t.Run(update, func(t *testing.T) {
			info := sourcePolicyPacket(t, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2}, 45000)
			at := info.Packet.Metadata().Timestamp
			diagnosticAdapter := core.Adapter{ID: "diagnostic", Version: 1, Validate: func(core.Binding) error { return nil }, Authorize: func(core.Binding) error { return nil }}
			registry, err := core.NewRegistry(diagnosticAdapter, voiprules.Adapter())
			require.NoError(t, err)
			cfg := core.Config{
				ProcessorID: "central", HunterID: "tap-local", Domains: []core.DomainID{0}, Registry: registry, Clock: offlinePolicyClock{at},
				MaxRules: 4, MaxBytes: 8192, MaxEndpoints: 4, MaxEndpointsPerRule: 1, MaxSubscribers: 2, SubscriptionBuffer: 2,
				MaxLifetime: time.Minute, SupportedProtocols: []core.Protocol{core.UDP},
			}
			runtime, err := core.NewRuntime(cfg, map[string]core.DomainID{"media": 0}, 4, nil)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, runtime.Store.Close()) })
			session := core.Session{ProcessorID: "central", Generation: 1}
			control, err := runtime.Store.StartSession("central", session)
			require.NoError(t, err)
			address := netip.MustParseAddr("192.0.2.2")
			diag := core.Binding{
				ID: "diagnostic", Session: session, Revision: 1, AdapterID: "diagnostic", ContextVersion: 1,
				Subject: core.Subject{ID: "device", Incarnation: "one"}, AttributionContext: "diagnostic", Scope: []core.Scope{{HunterID: "tap-local"}},
				Selectors: []core.Selector{{Address: address, Port: 45000, Protocol: core.UDP}}, Context: []byte("diagnostic/v1"),
				NotBefore: at.Add(-time.Second), ExpiresAt: at.Add(30 * time.Second),
			}
			owner := mediarules.Rule{
				ID: "first", Session: session, Revision: 1, Scope: []mediarules.Scope{{HunterID: "tap-local"}},
				Call:      mediarules.CallAssociation{CallID: "call", Lifetime: callregistry.Lifetime{Session: 1, Generation: 1}, SelectionRevision: 1, FilterIDs: []string{"selected"}},
				Endpoints: []mediarules.Endpoint{{Key: mediaadmission.EndpointKey{Addr: address, Port: 45000}, Kind: mediarules.RTP}},
				NotBefore: diag.NotBefore, ExpiresAt: diag.ExpiresAt,
			}
			roots := []core.Binding{diag}
			resolver := &learnedPublicationResolver{store: runtime.Store}
			if update == "between capture and owner" {
				resolver.before = func() {
					require.NoError(t, runtime.Store.ApplyDelta(control, 2, []core.Binding{mediarules.ToBinding(owner)}, nil))
				}
			} else {
				roots = append(roots, mediarules.ToBinding(owner))
			}
			require.NoError(t, runtime.Store.ApplySnapshot(control, 1, roots))
			s := NewLocalSource(LocalSourceConfig{ProcessorID: "tap", ProtocolMode: "voip", Interfaces: []string{"media"}, BatchSize: 1, BatchBuffer: 1})
			s.ctx = t.Context()
			t.Cleanup(s.radiusProcessor.Close)
			require.NoError(t, s.SetCapturePolicies(capturepolicy.CapturePolicies{Signalling: capturepolicy.SignallingNone, Media: capturepolicy.MediaProcessor}, resolver))
			require.NoError(t, s.SetLearnedRuntime(runtime, nil))
			s.processCapturedPacket(info, nil)
			require.Len(t, s.Batches(), 1)
			batch := <-s.Batches()
			t.Cleanup(batch.RunAfterProcess)
			if update == "between owner and final admission" {
				resolver.after = func() {
					other := owner
					other.ID, other.Revision, other.Call.CallID = "second", 2, "competing"
					require.NoError(t, runtime.Store.ApplyDelta(control, 2, []core.Binding{mediarules.ToBinding(other)}, nil))
				}
			}
			batch.RunBeforeProcess()
			require.Len(t, batch.Envelopes, 1)
			envelope := batch.Envelopes[0]
			require.Len(t, envelope.LearnedCaptureEvidence.GetCandidates(), len(roots))
			require.Equal(t, info.Packet.Data(), envelope.Data)
			out, err := grpcadapter.ToCapturedPacket(envelope)
			require.NoError(t, err)
			if update == "stable" {
				require.Equal(t, []string{"selected"}, envelope.InheritedMatchedFilterIDs)
				require.Equal(t, owner.Call.CallID, out.GetMetadata().GetSip().GetCallId())
			} else {
				require.Empty(t, envelope.InheritedMatchedFilterIDs)
				require.Empty(t, envelope.MatchedFilterIDs)
				require.Nil(t, out.GetMetadata().GetSip())
			}
			batch.RunAfterProcess()
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

type overflowTrapResolver struct {
	sourcePolicyResolver
	calls atomic.Uint64
}

func (r *overflowTrapResolver) ResolveMedia(packet gopacket.Packet, iface string) (capturepolicy.RemoteCallAssociation, bool) {
	r.calls.Add(1)
	return r.sourcePolicyResolver.ResolveMedia(packet, iface)
}

func TestLearnedOverflowNeverFallsBackToLegacyLocalOwnership(t *testing.T) {
	for _, direct := range []bool{false, true} {
		t.Run(map[bool]string{false: "deny", true: "independent-direct"}[direct], func(t *testing.T) {
			registry, err := core.NewRegistry(core.Adapter{ID: "diagnostic", Version: 1, Validate: func(core.Binding) error { return nil }, Authorize: func(core.Binding) error { return nil }})
			require.NoError(t, err)
			cfg := core.Config{ProcessorID: "central", HunterID: "tap-local", Domains: []core.DomainID{0}, MaxRules: 4, MaxBytes: 8192, MaxEndpoints: 4, MaxEndpointsPerRule: 1, MaxSubscribers: 2, SubscriptionBuffer: 2, MaxLifetime: time.Minute, Registry: registry, SupportedProtocols: []core.Protocol{core.UDP}}
			runtime, err := core.NewRuntime(cfg, map[string]core.DomainID{"media": 0}, 1, nil)
			require.NoError(t, err)
			defer func() { require.NoError(t, runtime.Store.Close()) }()
			session := core.Session{ProcessorID: "central", Generation: 1}
			control, err := runtime.Store.StartSession("central", session)
			require.NoError(t, err)
			now := time.Now()
			var bindings []core.Binding
			for _, id := range []string{"a", "b"} {
				bindings = append(bindings, core.Binding{ID: id, Session: session, Revision: 1, AdapterID: "diagnostic", ContextVersion: 1, Subject: core.Subject{ID: id, Incarnation: "one"}, AttributionContext: "diagnostic", Intents: []core.IntentRef{{ID: id, Revision: 1}}, Scope: []core.Scope{{HunterID: "tap-local", Domain: 0}}, Selectors: []core.Selector{{Address: netip.MustParseAddr("192.0.2.2"), Port: 45000, Protocol: core.UDP}}, Context: []byte("diagnostic/v1"), NotBefore: now.Add(-time.Second), ExpiresAt: now.Add(30 * time.Second)})
			}
			require.NoError(t, runtime.Store.ApplySnapshot(control, 1, bindings))
			s := NewLocalSource(LocalSourceConfig{ProcessorID: "tap", ProtocolMode: "voip", Interfaces: []string{"media"}, BatchSize: 1, BatchTimeout: time.Hour})
			s.SetApplicationFilter(&queuedSelectionFilter{direct: direct, active: capturepolicy.FilterSelectionProof{"first": {1}}})
			trap := &overflowTrapResolver{sourcePolicyResolver: sourcePolicyResolver{active: true, proof: capturepolicy.RemoteCallAssociation{CallID: "legacy-subset", InheritedFilterIDs: []string{"forbidden-inherited"}}}}
			require.NoError(t, s.SetCapturePolicies(capturepolicy.CapturePolicies{Signalling: capturepolicy.SignallingNone, Media: capturepolicy.MediaProcessor}, trap))
			require.NoError(t, s.SetLearnedRuntime(runtime, nil))
			ctx, cancel := context.WithCancel(context.Background())
			s.ctx = ctx
			input := make(chan capture.PacketInfo, 1)
			done := make(chan struct{})
			go func() { s.batchingWorker(input); close(done) }()
			defer func() { cancel(); <-done }()
			packet := sourcePolicyPacket(t, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 42, 1, 2, 3, 4}, 45000)
			// The shared signalling fixture uses source port 5060, which makes
			// gopacket try to decode this short RTP payload as truncated SIP.
			ip := packet.Packet.NetworkLayer().(*layers.IPv4)
			udp := packet.Packet.TransportLayer().(*layers.UDP)
			udp.SrcPort = 40000
			require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
			buffer := gopacket.NewSerializeBuffer()
			require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload(udp.Payload)))
			packet.Packet = gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
			packet.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}
			observed, err := s.normalizeLocalPacket(convertPacketInfo(packet))
			require.NoError(t, err)
			_, complete := core.PacketFacts(observed.Packet(), 0)
			require.True(t, complete, "overflow fixture must contain a complete transport header")
			input <- packet
			require.Eventually(t, func() bool { return runtime.Store.Status().CandidateOverflows > 0 }, time.Second, time.Millisecond)
			if direct {
				batch := <-s.Batches()
				require.Len(t, batch.Envelopes, 1)
				envelope := batch.Envelopes[0]
				require.Nil(t, envelope.LearnedCaptureEvidence)
				require.Empty(t, envelope.CaptureSelectionProof)
				require.Empty(t, envelope.InheritedMatchedFilterIDs)
				require.Equal(t, []string{"first"}, envelope.DirectMatchedFilterIDs)
				batch.RunAfterProcess()
			} else {
				require.Empty(t, s.Batches())
			}
			require.Zero(t, trap.calls.Load(), "overflow must not consult a legacy resolver to recover a partial owner")
			require.True(t, runtime.Store.Status().Ready)
		})
	}
}

// LearnedDirectHandoffFixture drives the native batching entrypoint. The
// external-package regression installs the same matcher as the tap command.
func LearnedDirectHandoffFixture(t *testing.T, at time.Time, bindings int, legacy bool) (*LocalSource, *core.Runtime, func(), []byte) {
	t.Helper()
	s := NewLocalSource(LocalSourceConfig{ProcessorID: "tap", Interfaces: []string{"policy.pcapng"}, BatchSize: 1, BatchBuffer: 1})
	s.ctx = t.Context()
	t.Cleanup(s.radiusProcessor.Close)
	runtime := offlinePolicyRuntime(t, at, bindings, 1)
	require.NoError(t, s.SetLearnedRuntime(runtime, nil))
	if legacy {
		s.SetApplicationFilter(&sourcePolicyFilter{direct: true})
	}
	bytes := finiteLocalFrame(t, 1)
	return s, runtime, func() {
		packet := gopacket.NewPacket(bytes, layers.LinkTypeEthernet, gopacket.Default)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(bytes), Length: len(bytes)}
		s.processCapturedPacket(capture.PacketInfo{Packet: packet, Interface: "policy.pcapng", LinkType: layers.LinkTypeEthernet}, nil)
	}, bytes
}

func TestLearnedMediaProofCannotDowngradeToSurvivingDirectSelection(t *testing.T) {
	for _, failure := range []string{"policy", "proof", "binding", "valid"} {
		t.Run(failure, func(t *testing.T) {
			at := time.Unix(1000, 0).UTC()
			runtime, _ := offlinePolicyRuntimeWithProof(t, at, 1, 1, []byte("original media artifact"))
			s := NewLocalSource(LocalSourceConfig{ProcessorID: "tap", Interfaces: []string{"policy.pcapng"}, BatchSize: 1, BatchBuffer: 1})
			s.ctx = t.Context()
			t.Cleanup(s.radiusProcessor.Close)
			s.SetApplicationFilter(&queuedSelectionFilter{direct: true, active: capturepolicy.FilterSelectionProof{"first": {1}}})
			policy := []byte("original capture policy")
			allowProof := true
			require.NoError(t, s.SetLearnedRuntime(runtime, func(envelope *pipeline.PacketEnvelope) bool {
				return allowProof && string(envelope.LearnedCaptureEvidence.GetCandidates()[0].GetLegacyMediaRule()) == "original media artifact"
			}, func() ([]byte, error) { return policy, nil }))
			raw := finiteLocalFrame(t, 1)
			packet := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
			packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}
			s.processCapturedPacket(capture.PacketInfo{Packet: packet, Interface: "policy.pcapng", LinkType: layers.LinkTypeEthernet}, nil)
			require.Len(t, s.Batches(), 1)
			batch := <-s.Batches()
			t.Cleanup(batch.RunAfterProcess)
			switch failure {
			case "policy":
				policy = []byte("replacement policy")
			case "proof":
				allowProof = false
			case "binding":
				_, err := runtime.Store.StartSession("central", core.Session{ProcessorID: "central", Generation: 2})
				require.NoError(t, err)
			}
			batch.RunBeforeProcess()
			if failure == "valid" {
				require.Len(t, batch.Envelopes, 1)
				require.Equal(t, []string{"first"}, batch.Envelopes[0].DirectMatchedFilterIDs)
				require.Equal(t, []byte("original media artifact"), batch.Envelopes[0].LearnedCaptureEvidence.GetCandidates()[0].GetLegacyMediaRule())
			} else {
				require.Empty(t, batch.Envelopes)
			}
			batch.RunAfterProcess()
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

func TestTapRestoredLearnedBindingCannotReleaseHistoricalReference(t *testing.T) {
	for _, direct := range []bool{false, true} {
		t.Run(map[bool]string{false: "reference only", true: "independent original direct"}[direct], func(t *testing.T) {
			at := time.Unix(1000, 0).UTC()
			runtime, control := offlinePolicyRuntimeWithProof(t, at, 1, 1, nil)
			rules := runtime.Store.ActiveRules()
			s := NewLocalSource(LocalSourceConfig{ProcessorID: "tap", Interfaces: []string{"policy.pcapng"}, BatchSize: 1, BatchBuffer: 2})
			s.ctx = t.Context()
			t.Cleanup(s.radiusProcessor.Close)
			require.NoError(t, s.SetLearnedRuntime(runtime, nil))
			s.SetApplicationFilter(&queuedSelectionFilter{direct: direct, active: capturepolicy.FilterSelectionProof{"first": {1}}})
			frame := finiteLocalFrame(t, 1)
			publish := func() *PacketBatch {
				packet := gopacket.NewPacket(frame, layers.LinkTypeEthernet, gopacket.Default)
				packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame)}
				s.processCapturedPacket(capture.PacketInfo{Packet: packet, Interface: "policy.pcapng", LinkType: layers.LinkTypeEthernet}, nil)
				require.Len(t, s.Batches(), 1)
				batch := <-s.Batches()
				t.Cleanup(batch.RunAfterProcess)
				return batch
			}
			old := publish()
			require.NoError(t, runtime.Store.ApplySnapshot(control, 2, nil))
			require.NoError(t, runtime.Store.ApplySnapshot(control, 3, rules))
			fresh := publish()
			require.True(t, captureadapter.ValidateCurrent(runtime.Store, old.Envelopes[0], s.SourceID()), "the same wire-visible reference exists again")
			require.False(t, captureadapter.ValidateLocalCurrent(runtime.Store, old.Envelopes[0], s.SourceID()), "the original local lifetime ended")
			require.True(t, captureadapter.ValidateLocalCurrent(runtime.Store, fresh.Envelopes[0], s.SourceID()))
			old.RunBeforeProcess()
			if direct {
				require.Len(t, old.Envelopes, 1)
				require.Nil(t, old.Envelopes[0].LearnedCaptureEvidence)
				require.True(t, old.Envelopes[0].CallLifecycleRejected)
				require.Equal(t, []string{"first"}, old.Envelopes[0].MatchedFilterIDs)
			} else {
				require.Empty(t, old.Envelopes)
			}
			fresh.RunBeforeProcess()
			require.Len(t, fresh.Envelopes, 1)
			require.NotNil(t, fresh.Envelopes[0].LearnedCaptureEvidence)
			old.RunAfterProcess()
			fresh.RunAfterProcess()
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}
