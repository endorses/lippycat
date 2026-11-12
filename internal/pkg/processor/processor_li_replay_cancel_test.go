//go:build (processor || tap || all) && li && linux

package processor

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
)

func TestLIReplayCancellationReleasesPendingResponseSnapshotAndPhysicalCall(t *testing.T) {
	p, _, filters, streams := responseWaitProcessor(t, 1)
	t.Cleanup(p.cancel)
	passes := uint32(2)
	p.SetPacketSource(source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused"}, OfflinePasses: &passes}))
	scope := "replay/canceled-response"
	invite := responseWaitLeg("cancel-before-request", 1, time.Now().UTC())
	response := responseWaitTrying(invite)
	key := scopedCallKey(scope, invite.VoIPData.CallID)
	response.CaptureScope, response.CaptureCallKey, response.ReplayPass = scope, key, 1
	admission, err := p.callLifecycle.Admit(key)
	require.NoError(t, err)
	before := p.getLIEncodingStats()
	p.processLIPacketWithAdmission(response, filters, nil, admission)
	admission.Release()
	require.Equal(t, 1, p.liStorage.correlation.Stats().PendingPackets, "the hour-long response wait owns a real deferred encoding snapshot")
	p.callLifecycle.mu.Lock()
	inflight := p.callLifecycle.totalInflight
	p.callLifecycle.mu.Unlock()
	require.EqualValues(t, 1, inflight, "only the snapshot's retained admission remains")

	finalized := make(chan CallFinalizationResult, 1)
	go func() { finalized <- p.callLifecycle.Finalize(key, CallFinalizationCaptureEnd) }()
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	require.Eventually(t, func() bool { return p.callLifecycle.IsFinalized(key) }, 5*time.Second, time.Millisecond)
	select {
	case result := <-finalized:
		t.Fatalf("physical finalization abandoned the deferred admission: %+v", result)
	default:
	}

	// Cancellation must release snapshots even when the correlator omits their
	// callbacks. It cannot wait for a matching request or renew the response wait.
	canceledJoin, cancelJoin := context.WithCancel(context.Background())
	cancelJoin()
	require.ErrorIs(t, p.finishLICapturePass(canceledJoin, scope), context.Canceled)
	p.cancel()
	require.NoError(t, p.finishLICapturePass(ctx, scope), "the canceled callback owner must settle independently of its original wait window")
	select {
	case result := <-finalized:
		require.True(t, result.Finalized)
		require.NoError(t, result.Err)
	case <-ctx.Done():
		t.Fatal("canceled deferred snapshot prevented physical finalization")
	}
	p.callLifecycle.mu.Lock()
	inflight = p.callLifecycle.totalInflight
	p.callLifecycle.mu.Unlock()
	require.Zero(t, inflight)
	shutdown := make(chan error, 1)
	go func() { shutdown <- p.Shutdown() }()
	select {
	case err := <-shutdown:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("shutdown did not join canceled response-wait ownership")
	}
	require.Equal(t, before, p.getLIEncodingStats(), "cancellation must not encode the pending authorized response")
	select {
	case product := <-streams[0]:
		t.Fatalf("canceled pending response emitted an LI product: %+v", product.Header)
	default:
	}
}
