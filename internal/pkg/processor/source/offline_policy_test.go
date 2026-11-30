package source

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	learnedadapter "github.com/endorses/lippycat/internal/pkg/learnedrules/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func offlinePolicyFile(t *testing.T, info capture.PacketInfo, at ...time.Time) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.pcapng")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer, err := pcapgo.NewNgWriter(file, info.LinkType)
	require.NoError(t, err)
	for _, stamp := range at {
		frame := info.Packet.Data()
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: stamp, CaptureLength: len(frame), Length: len(frame)}, frame))
	}
	require.NoError(t, writer.Flush())
	require.NoError(t, file.Close())
	return path
}
func requireOfflinePolicyProvenance(t *testing.T, batches []*PacketBatch, path string, times []time.Time) {
	t.Helper()
	var envelopes []*pipeline.PacketEnvelope
	for _, batch := range batches {
		require.True(t, batch.HistoricalReplay)
		envelopes = append(envelopes, batch.Envelopes...)
	}
	require.Len(t, envelopes, len(times))
	for i, env := range envelopes {
		require.Equal(t, pipeline.SourcePCAPReplay, env.Source.Kind)
		require.Equal(t, path, env.Source.InputFile)
		require.EqualValues(t, i, env.Source.LogicalSequence)
		require.Equal(t, times[i].UTC(), env.CaptureTime)
		require.Equal(t, env.CaptureTime, env.Packet().Metadata().Timestamp)
		require.NotNil(t, env.Source.PacketProvenance)
		require.Equal(t, env.CaptureTime, env.Source.PacketProvenance.OriginalCapture.Timestamp)
		require.EqualValues(t, i, env.Source.PacketProvenance.PhysicalOrdinal)
		require.Equal(t, path, env.Source.ObservationScope.InputFile())
		require.NotEmpty(t, env.Source.ObservationScope.CaptureEpoch())
	}
}

func TestOfflineConfiguredSIPPolicyRetainsOriginalProvenance(t *testing.T) {
	times := []time.Time{time.Unix(0, 0).UTC(), time.Unix(1<<34, 123).UTC()}
	path := offlinePolicyFile(t, sourcePolicyPacket(t, sourcePolicyMessage(), 5060), times...)
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, ProtocolMode: "voip", BatchSize: 100})
	s.SetApplicationFilter(&sourcePolicyFilter{direct: false})
	require.NoError(t, s.SetCapturePolicies(capturepolicy.CapturePolicies{Signalling: capturepolicy.SignallingAll, Media: capturepolicy.MediaProcessor}, nil))
	_, done := finiteLocalStart(t, s)
	batches := finiteLocalCollect(t, s)
	require.NoError(t, finiteLocalResult(t, done))
	requireOfflinePolicyProvenance(t, batches, path, times)
	for _, batch := range batches {
		for _, env := range batch.Envelopes {
			require.NotNil(t, env.Metadata)
			require.Empty(t, env.MatchedFilterIDs)
		}
	}
}

type offlinePolicyClock struct{ at time.Time }

func (c offlinePolicyClock) Now() time.Time       { return c.at }
func (offlinePolicyClock) Elapsed() time.Duration { return 0 }

func offlinePolicyRuntime(t *testing.T, at time.Time, bindings int, maxCandidates int) *core.Runtime {
	t.Helper()
	runtime, _ := offlinePolicyRuntimeWithProof(t, at, bindings, maxCandidates, nil)
	return runtime
}

func offlinePolicyRuntimeWithProof(t *testing.T, at time.Time, bindings, maxCandidates int, proof []byte) (*core.Runtime, core.Control) {
	t.Helper()
	adapterID := "diagnostic"
	if len(proof) != 0 {
		adapterID = "voip"
	}
	registry, err := core.NewRegistry(core.Adapter{ID: adapterID, Version: 1, Validate: func(core.Binding) error { return nil }, Authorize: func(core.Binding) error { return nil }})
	require.NoError(t, err)
	cfg := core.Config{ProcessorID: "central", HunterID: "tap-local", Domains: []core.DomainID{0}, MaxRules: 4, MaxBytes: 8192, MaxEndpoints: 4, MaxEndpointsPerRule: 1, MaxSubscribers: 2, SubscriptionBuffer: 2, MaxLifetime: time.Minute, Clock: offlinePolicyClock{at}, Registry: registry, SupportedProtocols: []core.Protocol{core.UDP}}
	runtime, err := core.NewRuntime(cfg, map[string]core.DomainID{"policy.pcapng": 0}, maxCandidates, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, runtime.Store.Close()) })
	session := core.Session{ProcessorID: "central", Generation: 1}
	control, err := runtime.Store.StartSession("central", session)
	require.NoError(t, err)
	var rules []core.Binding
	for i := 0; i < bindings; i++ {
		id := string(rune('a' + i))
		rules = append(rules, core.Binding{ID: id, Session: session, Revision: 1, AdapterID: adapterID, Proof: proof, ContextVersion: 1, Subject: core.Subject{ID: id, Incarnation: "one"}, AttributionContext: "diagnostic", Intents: []core.IntentRef{{ID: id, Revision: 1}}, Scope: []core.Scope{{HunterID: "tap-local", Domain: 0}}, Selectors: []core.Selector{{Address: netip.MustParseAddr("192.0.2.2"), Port: 55000, Protocol: core.UDP}}, Context: []byte("diagnostic/v1"), NotBefore: at.Add(-time.Second), ExpiresAt: at.Add(30 * time.Second)})
	}
	require.NoError(t, runtime.Store.ApplySnapshot(control, 1, rules))
	return runtime, control
}

func TestOfflineLearnedProductRetainsSelectedEnvelopeAndEvidence(t *testing.T) {
	for _, at := range []time.Time{time.Unix(0, 0).UTC(), time.Unix(1<<34, 123).UTC()} {
		info := capture.PacketInfo{Packet: gopacket.NewPacket(finiteLocalFrame(t, 1), layers.LayerTypeEthernet, gopacket.Default), LinkType: layers.LinkTypeEthernet}
		path := offlinePolicyFile(t, info, at)
		runtime := offlinePolicyRuntime(t, at, 1, 1)
		s := NewLocalSource(LocalSourceConfig{ProcessorID: "tap", OfflineFiles: []string{path}, BatchSize: 100})
		snapshot := []byte("captured-policy")
		require.NoError(t, s.SetLearnedRuntime(runtime, nil, func() ([]byte, error) { return snapshot, nil }))
		_, done := finiteLocalStart(t, s)
		batches := finiteLocalCollect(t, s)
		require.NoError(t, finiteLocalResult(t, done))
		requireOfflinePolicyProvenance(t, batches, path, []time.Time{at})
		require.Len(t, batches, 1)
		require.Equal(t, snapshot, batches[0].SignedCapturePolicy)
		env := batches[0].Envelopes[0]
		require.NotNil(t, env.LearnedCaptureEvidence)
		require.Len(t, env.LearnedCaptureEvidence.Candidates, 1)
		require.True(t, learnedadapter.ValidateCurrent(runtime.Store, env, "tap-local"))
		snapshot[0] = 'x'
		require.Equal(t, []byte("captured-policy"), batches[0].SignedCapturePolicy)
	}
}

func TestOfflineLearnedOverflowFallbackRetainsOriginalProvenance(t *testing.T) {
	times := []time.Time{time.Unix(0, 0).UTC(), time.Unix(1<<34, 123).UTC()}
	info := capture.PacketInfo{Packet: gopacket.NewPacket(finiteLocalFrame(t, 1), layers.LayerTypeEthernet, gopacket.Default), LinkType: layers.LinkTypeEthernet}
	path := offlinePolicyFile(t, info, times...)
	runtime := offlinePolicyRuntime(t, times[0], 2, 1)
	s := NewLocalSource(LocalSourceConfig{ProcessorID: "tap", OfflineFiles: []string{path}, BatchSize: 100})
	s.SetApplicationFilter(&queuedSelectionFilter{direct: true, active: capturepolicy.FilterSelectionProof{"first": {1}}})
	require.NoError(t, s.SetLearnedRuntime(runtime, nil))
	_, done := finiteLocalStart(t, s)
	batches := finiteLocalCollect(t, s)
	require.NoError(t, finiteLocalResult(t, done))
	requireOfflinePolicyProvenance(t, batches, path, times)
	require.Positive(t, runtime.Store.Status().CandidateOverflows)
	for _, batch := range batches {
		for _, env := range batch.Envelopes {
			require.Nil(t, env.LearnedCaptureEvidence)
			require.Empty(t, env.CaptureSelectionProof)
			require.Equal(t, []string{"first"}, env.DirectMatchedFilterIDs)
		}
	}
}

type offlineMediaProofResolver struct{ *sourceMediaProofResolver }

func (r offlineMediaProofResolver) ResolveMedia(packet gopacket.Packet, _ string) (capturepolicy.RemoteCallAssociation, bool) {
	return r.sourcePolicyResolver.ResolveMedia(packet, "media")
}

func TestOfflineConfiguredMediaPolicyPreservesProofAndCaptureTime(t *testing.T) {
	for _, at := range []time.Time{time.Unix(0, 0).UTC(), time.Unix(1<<34, 123).UTC()} {
		info := sourcePolicyPacket(t, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}, 45000)
		path := offlinePolicyFile(t, info, at)
		proof := &sourceMediaProofResolver{sourcePolicyResolver: &sourcePolicyResolver{active: true, proof: capturepolicy.RemoteCallAssociation{CallID: "policy", Lifetime: callregistry.Lifetime{Session: 9, Generation: 1}, SelectionRevision: 1, ProcessorID: "processor", ControlGeneration: 1, InheritedFilterIDs: []string{"opaque"}, CaptureSelectionProof: []byte("signed-at-capture")}}, expectedAt: at, allowProof: true}
		s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, ProtocolMode: "voip", BatchSize: 100})
		require.NoError(t, s.SetCapturePolicies(capturepolicy.CapturePolicies{Signalling: capturepolicy.SignallingNone, Media: capturepolicy.MediaProcessor}, offlineMediaProofResolver{proof}))
		_, done := finiteLocalStart(t, s)
		batches := finiteLocalCollect(t, s)
		require.NoError(t, finiteLocalResult(t, done))
		requireOfflinePolicyProvenance(t, batches, path, []time.Time{at})
		require.Equal(t, at, proof.checkedAt)
		env := batches[0].Envelopes[0]
		require.Equal(t, []byte("signed-at-capture"), env.CaptureSelectionProof)
		require.Equal(t, []string{"opaque"}, env.InheritedMatchedFilterIDs)
	}
}
