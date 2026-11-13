package captureadapter

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func liveCorrelationEnvelope(t *testing.T, facts observationscope.Facts, prefix observationscope.Scope) *pipeline.PacketEnvelope {
	t.Helper()
	scope, err := observationscope.New(facts)
	require.NoError(t, err)
	return &pipeline.PacketEnvelope{Source: pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, ObservationScope: scope, NativeEncapsulationScope: prefix}}
}
func TestLiveCorrelationCanonicalFactsAndMirrorProjection(t *testing.T) {
	empty, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true})
	require.NoError(t, err)
	base := observationscope.Facts{NodeID: "node", ProducerSessionID: "producer", CaptureEpoch: "epoch", InterfaceName: "eth0", InterfaceIndexKnown: true, IPVersion: 4, EncapsulationKnown: true}
	original := liveCorrelationEnvelope(t, base, empty)
	key, err := LiveCorrelationKey(original)
	require.NoError(t, err)
	require.True(t, ValidLiveCorrelationKey(key))
	require.Equal(t, key, mustLiveCorrelation(t, original))
	ipv6 := base
	ipv6.IPVersion = 6
	require.Equal(t, key, mustLiveCorrelation(t, liveCorrelationEnvelope(t, ipv6, empty)), "logical SIP/media can span IP families")
	for _, tc := range []struct {
		name   string
		change func(*observationscope.Facts)
	}{
		{"node", func(f *observationscope.Facts) { f.NodeID = "other" }},
		{"session", func(f *observationscope.Facts) { f.ProducerSessionID = "other" }},
		{"epoch", func(f *observationscope.Facts) { f.CaptureEpoch = "other" }},
		{"interface", func(f *observationscope.Facts) { f.InterfaceName = "eth1" }},
		{"unknown index", func(f *observationscope.Facts) { f.InterfaceIndexKnown = false }},
		{"known domain zero", func(f *observationscope.Facts) { f.ObservationDomainKnown = true }},
		{"unknown supplied path", func(f *observationscope.Facts) { f.EncapsulationKnown = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := base
			tc.change(&facts)
			require.NotEqual(t, key, mustLiveCorrelation(t, liveCorrelationEnvelope(t, facts, empty)))
		})
	}
	mirror := base
	mirror.InterfaceName = "eth1"
	mirror.InterfaceIndex = 9
	a, b := liveCorrelationEnvelope(t, base, empty), liveCorrelationEnvelope(t, mirror, empty)
	for _, env := range []*pipeline.PacketEnvelope{a, b} {
		env.Source.NativeCallDomainKnown = true
		env.Source.NativeCallDomain = 7
	}
	require.Equal(t, mustLiveCorrelation(t, a), mustLiveCorrelation(t, b), "configured logical domain shares mirrors only")
	b.Source.NativeCallDomain++
	require.NotEqual(t, mustLiveCorrelation(t, a), mustLiveCorrelation(t, b))
	require.Equal(t, base, a.Source.ObservationScope.Facts(), "projection never rewrites source facts")
}
func TestLiveCorrelationActualLayersRemainIndependentOfSuppliedKnownEmpty(t *testing.T) {
	vlan, err := observationscope.NewVLANLayer(0x8100, 7)
	require.NoError(t, err)
	vxlan, err := observationscope.NewVXLANLayer(netip.MustParseAddrPort("192.0.2.1:4000"), netip.MustParseAddrPort("192.0.2.2:4789"), 7)
	require.NoError(t, err)
	facts := observationscope.Facts{CaptureEpoch: "epoch", InterfaceName: "eth0", EncapsulationKnown: true}
	var keys []string
	for _, layers := range [][]observationscope.Layer{nil, {vlan}, {vxlan}, {vlan, vxlan}, {vxlan, vlan}} {
		prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: layers})
		require.NoError(t, err)
		env := liveCorrelationEnvelope(t, facts, prefix)
		key := mustLiveCorrelation(t, env)
		require.NotContains(t, keys, key)
		keys = append(keys, key)
		encoded, err := json.Marshal(env.Source)
		require.NoError(t, err)
		require.NotContains(t, string(encoded), "NativeEncapsulationScope")
		info := ToPacketInfo(env)
		require.Equal(t, prefix, info.NativeEncapsulationScope)
		restored := FromPacketInfo(info)
		require.Equal(t, prefix, restored.Source.NativeEncapsulationScope)
	}
	missing := liveCorrelationEnvelope(t, facts, observationscope.Scope{})
	_, err = LiveCorrelationKey(missing)
	require.ErrorIs(t, err, observationscope.ErrInvalidScope)
	invalid, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, NodeID: "hidden-source"})
	require.NoError(t, err)
	missing.Source.NativeEncapsulationScope = invalid
	_, err = LiveCorrelationKey(missing)
	require.ErrorIs(t, err, observationscope.ErrInvalidScope)
	legacy := FromPacketInfo(capture.PacketInfo{})
	key, err := LiveCorrelationKey(legacy)
	require.NoError(t, err)
	require.Empty(t, key)
	require.False(t, ValidLiveCorrelationKey(keys[0]+"x"))
	require.False(t, ValidLiveCorrelationKey("arbitrary"))
}
func mustLiveCorrelation(t *testing.T, envelope *pipeline.PacketEnvelope) string {
	t.Helper()
	key, err := LiveCorrelationKey(envelope)
	require.NoError(t, err)
	return key
}
