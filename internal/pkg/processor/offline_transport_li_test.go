//go:build (processor || tap || all) && li

package processor

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestRemotePreparedLIJoinsExactSessionAndPreservesSiblingAuthority(t *testing.T) {
	p, xid, filter := newLIProcessor(t, li.DeliveryX3Only)
	store, _ := preparedCustodyStore(t)
	p.packetCustody = &packetCustody{store: store, wake: make(chan struct{}, 1)}
	batch := preparedEventBatch(t, preparedCallPacket(t, dirCallID, 0, 0, 0))
	identity := &data.RawPacketIdentity{SourceId: batch.SourceID, ProducerSessionId: batch.ProducerSessionID, CaptureEpoch: batch.CaptureEpoch, DestinationId: "central", AckScope: "central"}
	first, err := p.beginPreparedCallCaptureForSession(batch, identity)
	require.NoError(t, err)
	identity.AckScope = "receiver"
	second, err := p.beginPreparedCallCaptureForSession(batch, identity)
	require.NoError(t, err)
	for _, capture := range []*preparedCallCapture{first, second} {
		key := scopedCallKey(capture.scope, dirCallID)
		admission, err := p.callLifecycle.Admit(key)
		require.NoError(t, err)
		offer := dirSIPPacket("INVITE "+dirTargetURI+" SIP/2.0", 0, dirRemoteURI, dirTargetURI, "", dirSDP(dirCoreAddr, dirCorePort))
		answer := dirSIPPacket("SIP/2.0 200 OK", 200, dirRemoteURI, dirTargetURI, "xyz", dirSDP(dirGWAddr, dirGWPort))
		for _, packet := range []*types.PacketDisplay{offer, answer} {
			packet.CaptureCallKey, packet.CaptureScope, packet.ReplayPass = key, capture.scope, 1
			p.processLIPacketWithAdmission(packet, []string{filter}, nil, admission)
		}
		admission.Release()
	}
	media := dirRTPPacket(42, dirCoreAddr, dirCorePort, dirGWAddr, dirGWPort)
	firstKey, secondKey := scopedCallKey(first.scope, dirCallID), scopedCallKey(second.scope, dirCallID)
	require.Equal(t, x2x3.PayloadDirectionToTarget, liMediaDirection.PayloadDirectionForCapture(xid, dirTarget, media, firstKey))
	require.Equal(t, x2x3.PayloadDirectionToTarget, liMediaDirection.PayloadDirectionForCapture(xid, dirTarget, media, secondKey))
	release, err := p.admitLICaptureCallback(&types.PacketDisplay{CaptureScope: first.scope, ReplayPass: 1})
	require.NoError(t, err)
	t.Cleanup(release)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, first.Finish(ctx), context.Canceled)
	require.False(t, p.callLifecycle.IsFinalized(firstKey))
	release()
	ctx, cancel = context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, first.Finish(ctx))
	require.True(t, p.callLifecycle.IsFinalized(firstKey))
	require.False(t, p.callLifecycle.IsFinalized(secondKey))
	require.Equal(t, x2x3.PayloadDirectionUnknown, liMediaDirection.PayloadDirectionForCapture(xid, dirTarget, media, firstKey))
	require.Equal(t, x2x3.PayloadDirectionToTarget, liMediaDirection.PayloadDirectionForCapture(xid, dirTarget, media, secondKey))
	require.NoError(t, second.Finish(ctx))
}
