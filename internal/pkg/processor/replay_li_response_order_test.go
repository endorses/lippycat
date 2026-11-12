//go:build (processor || tap || all) && li && linux

package processor

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
)

func TestReplayLIResponseWaitAllowsLaterRequestBeforeCaptureExpiry(t *testing.T) {
	p, _, filters, streams := responseWaitProcessor(t, 1)
	ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
	defer cancel()
	t.Cleanup(p.cancel)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused"}, OfflinePasses: sourceRepeatCountForLI(2)})
	p.SetPacketSource(local)
	at := time.Now().UTC().Add(-time.Hour)
	invite := responseWaitLeg("ordered-response", 1, at)
	trying := responseWaitTrying(invite)
	packets := []*data.CapturedPacket{correlationBlockingCapturedSIP(t, trying, filters), correlationBlockingCapturedSIP(t, invite, filters)}
	packets[0].Metadata.Sip.Method = ""
	packets[0].Metadata.Sip.ResponseCode = 100
	batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: local.SourceID(), CaptureEpoch: "response-order", Packets: packets})
	require.NoError(t, err)
	batch.HistoricalReplay = true
	batch.ReplayPass = 1
	for _, envelope := range batch.Envelopes {
		envelope.Source.ObservationTime = at
		envelope.Source.ObservationTimeKnown = true
	}
	processed := make(chan struct{})
	go func() { defer close(processed); p.processBatch(batch) }()
	select {
	case <-processed:
	case <-ctx.Done():
		p.cancel()
		<-processed
		t.Fatal("matching request was blocked behind its pending response")
	}
	require.NoError(t, p.finishLICapturePass(ctx, "replay/response-order"))
	require.NoError(t, ctx.Err(), "later request must resolve pending response without waiting for its wall deadline")
	require.EqualValues(t, 1, p.liStorage.correlation.Stats().ResponseWait["request"])
	for range 2 {
		responseWaitProduct(t, streams[0])
	}
}

func TestReplayLIPhysicalFinalizationJoinsAcceptedResponseCallback(t *testing.T) {
	p, _, filters, streams := responseWaitProcessor(t, 1)
	t.Cleanup(p.cancel)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused"}, OfflinePasses: sourceRepeatCountForLI(2)})
	p.SetPacketSource(local)
	at := time.Now().UTC().Add(-time.Hour)
	invite := responseWaitLeg("held-response", 1, at)
	trying := responseWaitTrying(invite)
	packet := correlationBlockingCapturedSIP(t, trying, filters)
	packet.Metadata.Sip.Method = ""
	packet.Metadata.Sip.ResponseCode = 100
	batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: local.SourceID(), CaptureEpoch: "held-response", Packets: []*data.CapturedPacket{packet}})
	require.NoError(t, err)
	batch.HistoricalReplay = true
	batch.ReplayPass = 1
	batch.Envelopes[0].Source.ObservationTime = at
	batch.Envelopes[0].Source.ObservationTimeKnown = true
	p.processBatch(batch)
	require.Equal(t, 1, p.liStorage.correlation.Stats().PendingPackets)
	key := scopedCallKey("replay/held-response", invite.VoIPData.CallID)
	finalized := make(chan CallFinalizationResult, 1)
	go func() { finalized <- p.callLifecycle.Finalize(key, CallFinalizationCaptureEnd) }()
	joined := false
	t.Cleanup(func() {
		p.cancel()
		if !joined {
			<-finalized
		}
	})
	require.Eventually(t, func() bool { return p.callLifecycle.IsFinalized(key) }, 5*time.Second, time.Millisecond)
	select {
	case <-finalized:
		joined = true
		t.Fatal("physical closure released an accepted deferred response")
	default:
	}
	// Logical completion releases the established response-wait decision. It
	// supplies no new capture time or authority to the accepted packet.
	p.liStorage.correlation.Finalize(invite.VoIPData.CallID)
	ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
	defer cancel()
	require.NoError(t, p.finishLICapturePass(ctx, "replay/held-response"))
	result := <-finalized
	joined = true
	require.NoError(t, result.Err)
	require.True(t, result.Finalized)
	require.NotNil(t, responseWaitProduct(t, streams[0]), "accepted response reaches its authorized destination before retirement joins")
}
