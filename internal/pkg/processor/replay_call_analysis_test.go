//go:build processor || tap || all

package processor

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"github.com/stretchr/testify/require"
)

func replayCallBatch(t *testing.T, node, epoch, callID string, replay bool, at time.Time) *source.PacketBatch {
	t.Helper()
	batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: node, CaptureEpoch: epoch, Packets: []*data.CapturedPacket{{TimestampNs: at.UnixNano(), Metadata: &data.PacketMetadata{SrcIp: "192.0.2.1", DstIp: "192.0.2.2", Transport: "udp", SrcPort: 5060, DstPort: 5060, Sip: &data.SIPMetadata{CallId: callID, Method: "INVITE", CseqNumber: 1, ViaBranch: "original-branch", FromTag: "from", ToTag: "to", FromUser: "12025550101", ToUser: "12025550102"}}}}})
	require.NoError(t, err)
	batch.HistoricalReplay = replay
	return batch
}

func TestReplayCallScopesSeparateRepeatedEpochAndConcurrentLiveIdentity(t *testing.T) {
	p, err := newTestProcessor(t, Config{ListenAddr: ":0", ProcessorID: "tap-scopes"})
	require.NoError(t, err)
	passes := uint32(2)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused-test-input"}, OfflinePasses: &passes})
	p.SetPacketSource(local)
	subscriber := p.subscriberManager.Add("scope-test")
	rawID := "same-call"
	at := time.Unix(100, 0)
	first := replayCallBatch(t, local.SourceID(), "epoch-one", rawID, true, at)
	p.processBatch(first)
	live := replayCallBatch(t, "live-hunter", "ignored-epoch", rawID, false, at)
	p.processBatch(live)
	require.Len(t, p.callAggregator.GetCalls(), 2)
	require.NoError(t, p.sessionOutputManager.FinishCaptureScope("replay/epoch-one"))
	require.True(t, p.callLifecycle.IsFinalized(scopedCallKey("replay/epoch-one", rawID)))
	require.False(t, p.callLifecycle.IsFinalized(scopedCallKey("live", rawID)))
	// Same INVITE attempt, endpoint tuple, tags and earlier time must be a fresh
	// capture association, while a live sibling remains independently active.
	second := replayCallBatch(t, local.SourceID(), "epoch-two", rawID, true, at.Add(-time.Minute))
	p.processBatch(second)
	require.Len(t, p.callAggregator.GetCalls(), 3)
	repeated, ok := p.callAggregator.GetCall(scopedCallKey("replay/epoch-two", rawID))
	require.True(t, ok)
	require.Equal(t, 1, repeated.PacketCount)
	liveCall, ok := p.callAggregator.GetCall(scopedCallKey("live", rawID))
	require.True(t, ok)
	require.Equal(t, 1, liveCall.PacketCount)
	// Correlation tags and matching telephone numbers cannot join distinct passes
	// or the concurrent live call. Public legs continue to expose wire Call-IDs.
	correlated := p.callCorrelator.GetCorrelatedCalls()
	require.Len(t, correlated, 3)
	for _, call := range correlated {
		require.Len(t, call.CallLegs, 1)
		require.Equal(t, rawID, call.CallLegs[rawID].CallID)
	}
	for range 3 {
		require.Equal(t, rawID, (<-subscriber).Packets[0].Metadata.Sip.CallId)
	}
	// A live peer claiming an encoded replay key is still in the live namespace.
	forged := scopedCallKey("replay/epoch-two", rawID)
	p.processBatch(replayCallBatch(t, local.SourceID(), "epoch-two", forged, false, at))
	_, ok = p.callAggregator.GetCall(scopedCallKey("live", forged))
	require.True(t, ok)
	require.Len(t, p.callAggregator.GetCalls(), 4)
}

func TestReplayPassRejectsUnsettleablePacketUpstream(t *testing.T) {
	p, err := newTestProcessor(t, Config{ListenAddr: ":0", ProcessorID: "tap-boundary"})
	require.NoError(t, err)
	p.upstreamManager = upstream.NewManager(upstream.Config{ForwardMode: "packets"}, nil)
	require.ErrorContains(t, p.finishLocalReplayPass(context.Background(), "local", time.Time{}, false), "no pass custody boundary")
	// Cancellation returns before touching output owners.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, p.finishLocalReplayPass(ctx, "local", time.Time{}, false), context.Canceled)
}

func TestReplayCaptureFinalizerAllowsLiveSiblingCallbackReentry(t *testing.T) {
	p, err := newTestProcessor(t, Config{ListenAddr: ":0", ProcessorID: "tap-reentry"})
	require.NoError(t, err)
	passes := uint32(2)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused"}, OfflinePasses: &passes})
	p.SetPacketSource(local)
	p.subscriberManager.Add("scope-reentry")
	p.processBatch(replayCallBatch(t, local.SourceID(), "pass", "same", true, time.Unix(100, 0)))
	var callbackJoined bool
	done := make(chan struct{})
	p.callLifecycle.Subscribe(func(event CallFinalizationEvent) {
		if event.CallID != scopedCallKey("replay/pass", "same") {
			return
		}
		go func() { p.processBatch(replayCallBatch(t, "live", "", "same", false, time.Unix(100, 0))); close(done) }()
		select {
		case <-done:
			callbackJoined = true
		case <-time.After(time.Second):
		}
	})
	require.NoError(t, p.sessionOutputManager.FinishCaptureScope("replay/pass"))
	<-done
	require.True(t, callbackJoined, "pass finalization must release monitor transition lock before callbacks")
	_, ok := p.callAggregator.GetCall(scopedCallKey("live", "same"))
	require.True(t, ok)
}

func TestOnePassCaptureScopesPrivateIdentityAndPreservesPublicCallID(t *testing.T) {
	p, err := newTestProcessor(t, Config{ListenAddr: ":0", ProcessorID: "tap-one"})
	require.NoError(t, err)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused"}})
	p.SetPacketSource(local)
	subscriber := p.subscriberManager.Add("one-pass")
	raw := scopedCallKey("live", "raw-peer-id")
	at := time.Unix(100, 0)
	p.processBatch(replayCallBatch(t, local.SourceID(), "epoch", raw, true, at))
	private := scopedCallKey("replay/epoch", raw)
	_, ok := p.callAggregator.GetCall(private)
	require.True(t, ok, "one finite pass owns a private capture identity")
	_, ok = p.callAggregator.GetCall(raw)
	require.False(t, ok, "reserved-looking raw text cannot become an internal identity")
	require.Equal(t, raw, (<-subscriber).Packets[0].Metadata.Sip.CallId)
	p.processBatch(replayCallBatch(t, "remote", "live-epoch", raw, false, at))
	_, ok = p.callAggregator.GetCall(scopedCallKey("live", raw))
	require.True(t, ok, "same raw live Call-ID remains independently owned")
	require.Equal(t, raw, (<-subscriber).Packets[0].Metadata.Sip.CallId)
	require.Len(t, p.callAggregator.GetCalls(), 2)
	require.NoError(t, p.sessionOutputManager.FinishCaptureScope("replay/epoch"))
	require.True(t, p.callLifecycle.IsFinalized(private))
	require.False(t, p.callLifecycle.IsFinalized(scopedCallKey("live", raw)))
}

func TestScopedCorrelationDoesNotCreateMissingTagIdentity(t *testing.T) {
	correlator := NewCallCorrelator()
	defer correlator.Stop()
	for _, scope := range []string{"", "live", "replay/pass"} {
		for _, tags := range [][2]string{{"", "to"}, {"from", ""}, {"", ""}} {
			packet := &data.CapturedPacket{TimestampNs: time.Unix(100, 0).UnixNano(), Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: scopedCallKey("live", "same"), FromTag: tags[0], ToTag: tags[1]}}}
			correlator.processPacketScoped(packet, "node", scope)
		}
	}
	require.Zero(t, correlator.GetCallCount())
}

func TestRepeatedLIRequiresJoinedSourceBeforeActivation(t *testing.T) {
	p, err := newTestProcessor(t, Config{ListenAddr: ":0", ProcessorID: "tap-li-guard"})
	require.NoError(t, err)
	passes := uint32(2)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"missing-input"}, OfflinePasses: &passes})
	p.SetPacketSource(local)
	p.config.LIEnabled = true
	require.ErrorContains(t, p.Start(context.Background()), "repeated offline capture requires ordered pass boundaries and native rearm")
	require.Empty(t, local.CurrentCaptureEpoch(), "source validation precedes input activation")
}
