//go:build tap || all

package voip

import (
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

func TestScopedCallAwareTimeoutUsesImmutablePhysicalScope(t *testing.T) {
	a, err := observationscope.New(observationscope.Facts{InputFile: "a.pcap"})
	require.NoError(t, err)
	b, err := observationscope.New(observationscope.Facts{InputFile: "b.pcap"})
	require.NoError(t, err)
	config := DefaultConfig()
	config.EnableCallAwareTimeout = true
	detector := NewCallIDDetector()
	defer detector.Close()
	detector.callID = "same"
	detector.set = true
	factory := &sipStreamFactory{config: config, callActive: func(string) bool { return true }, callActiveScoped: func(id string, scope observationscope.Scope) bool { return id == "same" && scope == a }}
	stream := &bufferedSIPStream{factory: factory, callIDDetector: detector, callSource: pipeline.SourceProvenance{ObservationScope: a}}
	require.True(t, stream.isAssociatedCallActive())
	stream.callSource.ObservationScope = b
	require.False(t, stream.isAssociatedCallActive(), "sibling file cannot extend this stream with raw Call-ID state")
}

type fileScopeAssemblyContext struct{ scope observationscope.Scope }

func (c fileScopeAssemblyContext) GetCaptureInfo() gopacket.CaptureInfo {
	return gopacket.CaptureInfo{AncillaryData: []any{pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, ObservationScope: c.scope}}}
}

func TestScopedCallStreamRetainsScopeWithinSharedMetadataCredit(t *testing.T) {
	scope, err := observationscope.New(observationscope.Facts{InputFile: strings.Repeat("physical/", 200)})
	require.NoError(t, err)
	owner := sipretention.New(0, 0)
	config := DefaultConfig()
	config.SIPRetention = owner
	factory := NewSipStreamFactoryWithConfig(t.Context(), nil, *config, nil).(*sipStreamFactory)
	network := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{192, 0, 2, 2})
	ports := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0x13, 0xc4}, []byte{0x13, 0xc5})
	stream := factory.New(network, ports, &layers.TCP{}, fileScopeAssemblyContext{scope: scope})
	require.NotNil(t, stream)
	_, fixed := sipFixedStreamCosts()
	require.GreaterOrEqual(t, owner.Snapshot().MetadataBytes, fixed+uint64(scope.RetainedTextBytes()))
	stream.ReassemblyComplete(nil)
	require.NoError(t, factory.Shutdown())
	require.Zero(t, owner.Snapshot().MetadataBytes)
	require.Zero(t, owner.Snapshot().PayloadBytes)

	limited := sipretention.New(0, fixed)
	config.SIPRetention = limited
	refused := NewSipStreamFactoryWithConfig(t.Context(), nil, *config, nil).(*sipStreamFactory)
	require.Nil(t, refused.New(network, ports, &layers.TCP{}, fileScopeAssemblyContext{scope: scope}))
	require.Zero(t, limited.Snapshot().MetadataBytes)
	require.NoError(t, refused.Shutdown())
}

func TestScopedCallTCPEnvelopePreservesPhysicalDomainAndBindsNativeOwner(t *testing.T) {
	physical, err := observationscope.New(observationscope.Facts{InputFile: "same.pcap", ObservationDomain: 9, ObservationDomainKnown: true})
	require.NoError(t, err)
	info := provenanceTestTCPPacket(t, 1, []byte("OPTIONS"))
	info.ObservationScope = physical
	handler := NewTapTCPHandler(nil)
	require.NoError(t, handler.SetFileCorrelationIsolation(true))
	unbound := handler.envelopeForPacket(info)
	require.False(t, unbound.Source.NativeCallDomainKnown)
	require.NoError(t, handler.SetFileCorrelationDomain(2))
	bound := handler.envelopeForPacket(info)
	require.True(t, bound.Source.NativeCallDomainKnown)
	require.Equal(t, uint32(2), bound.Source.NativeCallDomain)
	require.Equal(t, physical, bound.Source.ObservationScope)
}
