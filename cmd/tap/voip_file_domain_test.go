//go:build tap || all

package tap

import (
	"bytes"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/voip"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/stretchr/testify/require"
)

func TestTapFileRoutingConfiguredDomainsOwnIdenticalPhysicalFacts(t *testing.T) {
	config := voipprocessor.DefaultConfig()
	config.FileCorrelationIsolation = true
	config.ObservationClock = observationclock.NewReplay()
	config.ObservationClock.Advance(time.Unix(100, 0))
	config.ApplicationFilter, config.NeedFilterIDs = tapAdmissionFilter{}, true
	routing, err := newTapVoIPRouting(config, *voip.GetConfig(), 1, nil, time.Hour, nil, tapVoIPSourcePolicy{InterfaceDomains: map[string]mediaadmission.DomainID{"left": 0, "right": 1}})
	require.NoError(t, err)
	t.Cleanup(routing.Close)
	scope, err := observationscope.New(observationscope.Facts{NodeID: "tap", CaptureEpoch: "pass", InputFile: "same.pcapng", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true})
	require.NoError(t, err)
	frames := tapFileIsolationFrames(t)
	packet := func(index int, iface string) capture.PacketInfo {
		info := frames[index]
		info.Interface, info.SourcePath, info.ObservationScope = iface, scope.InputFile(), scope
		return info
	}
	left := routing.adapter.ProcessPacketInfo(packet(0, "left"))
	require.NotNil(t, left)
	t.Cleanup(left.Release)
	rightMedia := routing.adapter.ProcessPacketInfo(packet(1, "right"))
	require.NotNil(t, rightMedia)
	t.Cleanup(rightMedia.Release)
	require.Equal(t, callregistry.MediaUnresolved, rightMedia.GetMediaResolution().Status)
	right := routing.adapter.ProcessPacketInfo(packet(0, "right"))
	require.NotNil(t, right)
	t.Cleanup(right.Release)
	require.Equal(t, "file-call", left.GetCallID())
	require.Equal(t, left.GetCallID(), right.GetCallID())
	require.NotEqual(t, left.GetCorrelationKey(), right.GetCorrelationKey())
	physical, err := observationscope.FileCorrelationKey(scope)
	require.NoError(t, err)
	for index, iface := range []string{"left", "right"} {
		key, err := observationscope.FileCorrelationDomainKey(physical, uint32(index))
		require.NoError(t, err)
		media := routing.adapter.ProcessPacketInfo(packet(1, iface))
		require.NotNil(t, media)
		t.Cleanup(media.Release)
		require.Equal(t, callregistry.MediaResolved, media.GetMediaResolution().Status)
		require.Equal(t, key, media.GetCorrelationKey())
		// TCP handlers must use the identical domain-bound registry namespace as
		// UDP admission while retaining the original packet's physical facts.
		message := bytes.ReplaceAll(frames[0].Packet.TransportLayer().LayerPayload(), []byte("file-call"), []byte("tcp-file-call"))
		at := time.Unix(100, 0)
		event, err := sharedsip.Parse(message, sharedsip.OptionsForEndpoints(at, "192.0.2.1:5060", "192.0.2.2:5060"))
		require.NoError(t, err)
		tcp := tapTCPPacket(t, iface, 1, message, at)
		require.True(t, routing.handlers[index].HandleParsedSIPMessageFromSource(message, event, "192.0.2.1:5060", "192.0.2.2:5060", tcp.Packet.NetworkLayer().NetworkFlow(), tcp.Packet.TransportLayer().TransportFlow(), pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, InterfaceName: iface, InputFile: scope.InputFile(), ObservationScope: scope}))
		select {
		case injected := <-routing.injection:
			require.Equal(t, scope, injected.PacketInfo.ObservationScope)
			require.Equal(t, "tcp-file-call", injected.Metadata.GetSip().GetCallId())
			require.NotEmpty(t, routing.adapter.FilterCacheKeyForScopeLifetime("tcp-file-call", iface, key, injected.CallLifetime), "TCP registry identity must match domain-scoped source lookup")
		case <-time.After(time.Second):
			t.Fatal("domain-scoped TCP injection missing")
		}
	}
}
