//go:build processor || tap || all

package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"github.com/stretchr/testify/require"
)

func TestBestEffortReplayStartupPreservesPreviouslyAcceptedLiveCallKeys(t *testing.T) {
	p := bestEffortCaptureTestProcessor(t, 8, true)
	p.config.TLSEnabled, p.config.TLSClientAuth = true, true
	p.SetPacketSource(source.NewGRPCSource(source.GRPCSourceConfig{}))
	require.NoError(t, p.prepareBestEffortReplayStartup())

	const liveSource = "current.edge.example.test"
	const callID = "shared-dialog"
	at := time.Unix(100, 7).UTC()
	livePacket := preparedCallPacket(t, callID, 0, 0, 0)
	livePacket.OfflineProvenance = nil
	liveBatch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: liveSource, Packets: []*data.CapturedPacket{livePacket}})
	require.NoError(t, err)
	require.NoError(t, p.processBatchChecked(liveBatch))
	_, found := p.callAggregator.GetCall(callID)
	require.True(t, found)
	_, found = p.callAggregator.GetCall(scopedCallKey("live", callID))
	require.False(t, found)
	beforeReplay, err := p.correlatedCallSnapshot()
	require.NoError(t, err)
	require.Len(t, beforeReplay, 1)
	require.Equal(t, generateCorrelationID("from", "to"), beforeReplay[0].CorrelationID)
	require.Equal(t, callID, beforeReplay[0].CallLegs[callID].CallID)

	// The normal stream readiness check remains valid after live traffic.
	require.NoError(t, p.prepareBestEffortCallScopes())
	identity := packetwire.BestEffortReplayIdentity{ProducerSessionID: "replay", CaptureEpoch: "first"}
	fileAnalysisTime := time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)
	filePacket := withOfflineLICapture(t, livePacket, at, fileAnalysisTime, false, false)
	fileBatch := bestEffortPreparedBatch(t, identity, filePacket)
	owner, err := p.beginPreparedCallCaptureForBestEffort(fileBatch, identity)
	require.NoError(t, err)
	require.NoError(t, owner.ProcessBatch(fileBatch))
	fileScope, err := fileCallScope(owner.scope, fileBatch.Envelopes[0].Source.ObservationScope)
	require.NoError(t, err)
	fileKey := scopedCallKey(fileScope, callID)
	_, found = p.callAggregator.GetCall(fileKey)
	require.True(t, found)
	require.Len(t, p.callCorrelator.GetCorrelatedCalls(), 2)
	writers := p.sessionOutputManager.writer
	liveWriter, fileWriter := writers.writers[callID], writers.writers[fileKey]
	require.NotNil(t, liveWriter)
	require.NotNil(t, fileWriter)
	require.NotEqual(t, liveWriter.sipFilePath, fileWriter.sipFilePath)
	mixed, err := p.correlatedCallSnapshot()
	require.NoError(t, err)
	require.Equal(t, beforeReplay, mixed, "historical exact-time calls stay outside the legacy live projection")

	// A live peer sending the literal internal file key does not share or
	// modify the imported call. Its literal wire ID stays the display value.
	require.NoError(t, p.processBatchChecked(replayCallBatch(t, liveSource, "live", fileKey, false, at)))
	escapedLiveKey := scopedCallKey("live", fileKey)
	_, found = p.callAggregator.GetCall(escapedLiveKey)
	require.True(t, found)
	require.Equal(t, fileKey, displayScopedCallID(escapedLiveKey))
	fileCall, found := p.callAggregator.GetCall(fileKey)
	require.True(t, found)
	require.Equal(t, 1, fileCall.PacketCount)

	require.NoError(t, owner.Finish(t.Context()))
	require.True(t, p.callLifecycle.IsFinalized(fileKey))
	require.False(t, p.callLifecycle.IsFinalized(callID))
	require.False(t, p.callLifecycle.IsFinalized(escapedLiveKey))
	require.Same(t, liveWriter, writers.writers[callID])
	require.Nil(t, writers.writers[fileKey])
	afterReplay, err := p.correlatedCallSnapshot()
	require.NoError(t, err)
	require.Len(t, afterReplay, 2)
}

func TestBestEffortReplayStartupReservesEligibleIngress(t *testing.T) {
	for _, tc := range []struct {
		name              string
		local, clientAuth bool
		upstream          string
		preparedAtStartup bool
	}{
		{name: "unverified clients"},
		{name: "local tap", local: true, clientAuth: true},
		{name: "packet relay", clientAuth: true, upstream: "packets"},
		{name: "event relay", clientAuth: true, upstream: "events", preparedAtStartup: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := bestEffortCaptureTestProcessor(t, 8, false)
			p.config.TLSEnabled, p.config.TLSClientAuth = true, tc.clientAuth
			if tc.local {
				p.SetPacketSource(source.NewLocalSource(source.LocalSourceConfig{}))
			} else {
				p.SetPacketSource(source.NewGRPCSource(source.GRPCSourceConfig{}))
			}
			if tc.upstream != "" {
				p.upstreamManager = upstream.NewManager(upstream.Config{ForwardMode: tc.upstream}, nil)
				t.Cleanup(p.upstreamManager.Disconnect)
			}
			require.NoError(t, p.prepareBestEffortReplayStartup())
			require.Equal(t, tc.preparedAtStartup, p.preparedCallScopes.Load())
			require.Equal(t, tc.preparedAtStartup, p.preparedLegacyLiveKeys.Load())
		})
	}
}

func TestBestEffortReplayStartupKeepsAnExistingScopedComposition(t *testing.T) {
	p := bestEffortCaptureTestProcessor(t, 8, false)
	p.config.TLSEnabled, p.config.TLSClientAuth = true, true
	p.SetPacketSource(source.NewGRPCSource(source.GRPCSourceConfig{}))
	require.NoError(t, p.prepareBestEffortCallScopes())
	require.NoError(t, p.prepareBestEffortReplayStartup())
	require.True(t, p.preparedCallScopes.Load())
	require.False(t, p.preparedLegacyLiveKeys.Load())
	require.Equal(t, "live", p.rawCallScope(&source.PacketBatch{}))
}
