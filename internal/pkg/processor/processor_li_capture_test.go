//go:build (processor || tap || all) && li

package processor

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestLICaptureCallbacksCanceledSettlementRetainsSealedOwner(t *testing.T) {
	var callbacks liCaptureCallbacks
	release, err := callbacks.admit("replay/first")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, callbacks.join(ctx, "replay/first"), context.Canceled)
	_, err = callbacks.admit("replay/second")
	require.Error(t, err, "a canceled join cannot reopen admission before the old callbacks finish")
	_, err = callbacks.admit("replay/first")
	require.Error(t, err, "the canceled pass remains sealed")
	release()
	release()
	require.NoError(t, callbacks.join(context.Background(), "replay/first"))
	next, err := callbacks.admit("replay/second")
	require.NoError(t, err)
	release() // A late old release cannot decrement the new pass's count.
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, callbacks.join(ctx, "replay/second"), context.Canceled)
	next()
	require.NoError(t, callbacks.join(context.Background(), "replay/second"))
}

func TestLICaptureCallbackSettlementWaitsOnlyForFiniteScope(t *testing.T) {
	p, _, _ := newLIProcessor(t, li.DeliveryX2Only)
	replay := &types.PacketDisplay{ReplayPass: 1, CaptureScope: "replay/first", CaptureCallKey: scopedCallKey("replay/first", "same-call")}
	release, err := p.admitLICaptureCallback(replay)
	require.NoError(t, err)
	t.Cleanup(release)
	live, err := p.admitLICaptureCallback(&types.PacketDisplay{CaptureCallKey: scopedCallKey("live", "same-call")})
	require.NoError(t, err)
	defer live()
	joined := make(chan error, 1)
	go func() { joined <- p.finishLICapturePass(context.Background(), "replay/first") }()
	// Observe the seal rather than assuming the join goroutine has run.
	require.Eventually(t, func() bool {
		p.liStorage.captureCallbacks.mu.Lock()
		defer p.liStorage.captureCallbacks.mu.Unlock()
		return p.liStorage.captureCallbacks.sealed
	}, time.Second, time.Millisecond)
	select {
	case err := <-joined:
		t.Fatalf("settlement returned before its callback released: %v", err)
	default:
	}
	require.Error(t, p.finishLICapturePass(context.Background(), "replay/wrong"))
	release()
	select {
	case err := <-joined:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("finite callback did not settle independently of live sibling")
	}
}

func TestLICaptureFinalizationRetainsLiveSiblingMedia(t *testing.T) {
	p, xid, filterID := newLIProcessor(t, li.DeliveryX3Only)
	passes := uint32(2)
	p.SetPacketSource(source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused.pcap"}, OfflinePasses: &passes}))
	liveKey := scopedCallKey("live", dirCallID)
	replayKey := scopedCallKey("replay/first", dirCallID)
	for _, key := range []string{liveKey, replayKey} {
		offer := dirSIPPacket("INVITE "+dirTargetURI+" SIP/2.0", 0, dirRemoteURI, dirTargetURI, "", dirSDP(dirCoreAddr, dirCorePort))
		answer := dirSIPPacket("SIP/2.0 200 OK", 200, dirRemoteURI, dirTargetURI, "xyz", dirSDP(dirGWAddr, dirGWPort))
		offer.CaptureCallKey, answer.CaptureCallKey = key, key
		admission, err := p.callLifecycle.Admit(key)
		require.NoError(t, err)
		p.processLIPacketWithAdmission(offer, []string{filterID}, nil, admission)
		p.processLIPacketWithAdmission(answer, []string{filterID}, nil, admission)
		admission.Release()
	}
	media := dirRTPPacket(42, dirCoreAddr, dirCorePort, dirGWAddr, dirGWPort)
	require.Equal(t, x2x3.PayloadDirectionToTarget, liMediaDirection.PayloadDirectionForCapture(xid, dirTarget, media, liveKey))
	require.Equal(t, x2x3.PayloadDirectionToTarget, liMediaDirection.PayloadDirectionForCapture(xid, dirTarget, media, replayKey))
	require.Equal(t, 2, liMediaDirection.Stats().CallsTracked)
	require.Empty(t, p.callAggregator.GetCalls(), "only LI observed this call; there is no analyzer or writer observation")
	require.NoError(t, p.sessionOutputManager.FinishCaptureScope("replay/first"))
	require.True(t, p.callLifecycle.IsFinalized(replayKey))
	require.Equal(t, 1, liMediaDirection.Stats().CallsTracked)
	require.Equal(t, x2x3.PayloadDirectionUnknown, liMediaDirection.PayloadDirectionForCapture(xid, dirTarget, media, replayKey))
	require.Equal(t, x2x3.PayloadDirectionToTarget, liMediaDirection.PayloadDirectionForCapture(xid, dirTarget, media, liveKey))
	require.False(t, p.callLifecycle.IsFinalized(liveKey))
	require.Equal(t, dirCallID, media.VoIPData.CallID)
}

func TestLIDeliveryPrivateCaptureKeysPreserveLiveLifecycleGate(t *testing.T) {
	p, _, _ := newLIProcessor(t, li.DeliveryX3Only)
	forged := "lc-li-capture:v1:" + strings.Repeat("a", 64)
	require.Equal(t, forged, p.liDeliveryCallKey(forged), "legacy unscoped identity remains unchanged")
	require.False(t, p.isLIReplayDeliveryKey(forged), "ordinary processors never trust the replay delivery namespace")
	passes := uint32(2)
	p.SetPacketSource(source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused"}, OfflinePasses: &passes}))
	live := scopedCallKey("live", forged)
	replay := scopedCallKey("replay/first", forged)
	liveDelivery, replayDelivery := p.liDeliveryCallKey(live), p.liDeliveryCallKey(replay)
	require.NotEqual(t, forged, liveDelivery)
	require.NotEqual(t, liveDelivery, replayDelivery)
	require.LessOrEqual(t, len(replayDelivery), 128)
	require.False(t, p.isLIReplayDeliveryKey(liveDelivery), "forged original text cannot give live traffic the replay drain exemption")
	require.True(t, p.isLIReplayDeliveryKey(replayDelivery))
	admission, err := p.callLifecycle.Admit(live)
	require.NoError(t, err)
	generation := admission.Generation()
	admission.Release()
	active, err := p.admitLIDeliveryCall(liveDelivery, generation)
	require.NoError(t, err)
	active.Release()
	require.True(t, p.callLifecycle.Finalize(live, CallFinalizationProtocolComplete).Finalized)
	_, err = p.admitLIDeliveryCall(liveDelivery, generation)
	require.Error(t, err, "live delayed delivery must recheck the original bounded lifecycle owner")
}
