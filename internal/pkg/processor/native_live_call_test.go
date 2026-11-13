//go:build processor || tap || all

package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestNativeLiveCallOutputAndCleanupUseExactPrivateOwner(t *testing.T) {
	local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "native-live"})
	cfg := voipprocessor.DefaultConfig()
	cfg.LiveCorrelationIsolation = true
	native := voipprocessor.New(cfg)
	adapter := voipprocessor.NewSourceAdapter(native)
	defer adapter.Close()
	local.SetVoIPProcessor(adapter)
	p := preparedCallProcessor(t)
	p.SetPacketSource(local)
	require.NoError(t, p.sessionOutputManager.SetCallIDDisplay(displayScopedCallID))
	p.sessionOutputManager.SetVoIPPortCleaner(replayCallPortCleaner{local: local})
	p.RefreshLocalCallLifecycleObserver()
	raw := liTestSIPFrame(t, []byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: same-native-live\r\nFrom: <sip:a@example.test>;tag=from\r\nTo: <sip:b@example.test>;tag=to\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"), false)
	var scopes, correlations, paths []string
	for _, epoch := range []string{"first", "second"} {
		at := time.Unix(1700000000, 123000000)
		packet := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}
		physical, err := observationscope.New(observationscope.Facts{NodeID: local.SourceID(), ProducerSessionID: "source", CaptureEpoch: epoch, InterfaceName: "eth0", IPVersion: 4, EncapsulationKnown: true})
		require.NoError(t, err)
		info := capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: "eth0", ObservationScope: physical}
		result := adapter.ProcessPacketInfo(info)
		require.NotNil(t, result)
		require.True(t, result.IsVoIPPacket())
		batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: local.SourceID(), Packets: []*data.CapturedPacket{{Data: raw, LinkType: uint32(layers.LinkTypeEthernet), TimestampNs: at.UnixNano(), CaptureLength: uint32(len(raw)), OriginalLength: uint32(len(raw)), Metadata: result.GetMetadata()}}})
		require.NoError(t, err)
		correlation := result.GetCorrelationKey()
		result.Release()
		batch.Envelopes[0].Source = captureadapter.FromPacketInfo(info).Source
		scope, owner, err := p.callPacketScope(batch, 0)
		require.NoError(t, err)
		require.Empty(t, owner, "local live shares existing wall-clock ownership")
		expected, err := liveCallScopeFromKey(correlation)
		require.NoError(t, err)
		require.Equal(t, expected, scope)
		require.Equal(t, "live", callScopeOwner(scope))
		require.True(t, callScopeBelongsTo(scope, "live"))
		require.NoError(t, p.processBatchChecked(batch))
		key := scopedCallKey(scope, "same-native-live")
		call, ok := p.callAggregator.GetCall(key)
		require.True(t, ok)
		require.Equal(t, 1, call.PacketCount)
		p.sessionOutputManager.writer.mu.RLock()
		writer := p.sessionOutputManager.writer.writers[key]
		require.NotNil(t, writer)
		paths = append(paths, writer.sipFilePath)
		p.sessionOutputManager.writer.mu.RUnlock()
		scopes = append(scopes, scope)
		correlations = append(correlations, correlation)
		var metadata data.PacketMetadata
		require.NoError(t, proto.Unmarshal(batch.Envelopes[0].Metadata.Payload, &metadata))
		require.Equal(t, "same-native-live", metadata.GetSip().GetCallId(), "private output scope cannot replace wire metadata")
	}
	require.NotEqual(t, scopes[0], scopes[1])
	require.NotEqual(t, paths[0], paths[1])
	require.Len(t, p.callAggregator.GetCalls(), 2)
	require.Empty(t, p.callCorrelator.analysisClocks, "no new replay owners or per-file clocks for live namespaces")
	require.NoError(t, p.sessionOutputManager.FinishCaptureScope(scopes[0]))
	_, exists := native.CallScope("same-native-live", correlations[0])
	require.False(t, exists)
	_, exists = native.CallScope("same-native-live", correlations[1])
	require.True(t, exists)
	require.False(t, p.callLifecycle.IsFinalized(scopedCallKey(scopes[1], "same-native-live")))
	require.NoError(t, p.sessionOutputManager.FinishCaptureScope(scopes[1]))
	_, exists = native.CallScope("same-native-live", correlations[1])
	require.False(t, exists)
}
