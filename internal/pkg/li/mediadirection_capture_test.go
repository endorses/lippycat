//go:build li

package li

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestMediaDirectionCaptureKeysIsolateReusedCallAndSSRC(t *testing.T) {
	r := newTestResolver(t, MediaDirectionConfig{MaxCalls: 2})
	xid := uuid.New()
	const live = "private-live-key"
	const first = "private-replay-one-key"
	const second = "private-replay-two-key"
	offer := inviteRequest(testCallID, remoteURI, targetURI, sdpBody(coreAddr, corePort))
	answer := inviteOK(testCallID, remoteURI, targetURI, sdpBody(gwAddr, gwPort))
	originalOffer := string(offer.VoIPData.RawSIP)
	r.ObserveSIPForCapture(xid, msisdnTarget, offer, live)
	r.ObserveSIPForCapture(xid, msisdnTarget, answer, live)
	media := rtpPkt(testCallID, ssrcToTarget, coreAddr, corePort, gwAddr, gwPort)
	require.Equal(t, x2x3.PayloadDirectionToTarget, r.PayloadDirectionForCapture(xid, msisdnTarget, media, live))
	require.Equal(t, x2x3.PayloadDirectionUnknown, r.PayloadDirectionForCapture(xid, msisdnTarget, media, first), "another capture cannot inherit the live SSRC verdict")
	// The same raw Call-ID, tuple and SSRC can name different physical evidence.
	// Here the target advertised coreAddr, giving the opposite media direction.
	replayOffer := inviteRequest(testCallID, targetURI, remoteURI, sdpBody(coreAddr, corePort))
	replayAnswer := inviteOK(testCallID, targetURI, remoteURI, sdpBody(gwAddr, gwPort))
	r.ObserveSIPForCapture(xid, msisdnTarget, replayOffer, first)
	r.ObserveSIPForCapture(xid, msisdnTarget, replayAnswer, first)
	require.Equal(t, x2x3.PayloadDirectionFromTarget, r.PayloadDirectionForCapture(xid, msisdnTarget, media, first))
	require.Equal(t, x2x3.PayloadDirectionToTarget, r.PayloadDirectionForCapture(xid, msisdnTarget, media, live))
	require.Equal(t, 2, r.Stats().CallsTracked)
	r.ObserveSIPForCapture(xid, msisdnTarget, replayOffer, second)
	require.Equal(t, 2, r.Stats().CallsTracked, "capture namespaces share the configured global cap")
	require.Equal(t, uint64(1), r.Stats().CallsDropped)
	require.Equal(t, x2x3.PayloadDirectionUnknown, r.PayloadDirectionForCapture(xid, msisdnTarget, media, second))
	r.ClearCall(first)
	require.Equal(t, 1, r.Stats().CallsTracked)
	require.Equal(t, x2x3.PayloadDirectionUnknown, r.PayloadDirectionForCapture(xid, msisdnTarget, media, first))
	require.Equal(t, x2x3.PayloadDirectionToTarget, r.PayloadDirectionForCapture(xid, msisdnTarget, media, live), "retiring replay leaves live sibling media intact")
	r.ObserveSIPForCapture(xid, msisdnTarget, replayOffer, second)
	r.ObserveSIPForCapture(xid, msisdnTarget, replayAnswer, second)
	require.Equal(t, x2x3.PayloadDirectionFromTarget, r.PayloadDirectionForCapture(xid, msisdnTarget, media, second))
	require.Equal(t, testCallID, offer.VoIPData.CallID)
	require.Equal(t, originalOffer, string(offer.VoIPData.RawSIP), "private identity never rewrites captured SIP")
	require.Equal(t, testCallID, media.VoIPData.CallID)
}

func TestMediaDirectionCaptureKeyDoesNotChangeLegacyAttribution(t *testing.T) {
	r := newTestResolver(t, MediaDirectionConfig{})
	xid := uuid.New()
	observeIncomingCall(r, xid, testCallID)
	media := rtpPkt(testCallID, ssrcToTarget, coreAddr, corePort, gwAddr, gwPort)
	require.Equal(t, r.PayloadDirection(xid, msisdnTarget, media), r.PayloadDirectionForCapture(xid, msisdnTarget, media, testCallID))
	require.Equal(t, x2x3.PayloadDirectionToTarget, r.PayloadDirection(xid, msisdnTarget, media))
	require.Equal(t, x2x3.PayloadDirectionUnknown, r.PayloadDirectionForCapture(xid, msisdnTarget, media, ""))
	before := r.Stats().CallsTracked
	r.ObserveSIPForCapture(xid, msisdnTarget, inviteRequest("other", targetURI, remoteURI, sdpBody(coreAddr, corePort)), "")
	require.Equal(t, before, r.Stats().CallsTracked, "an absent private key cannot allocate or borrow media attribution")
	r.ClearCall(testCallID)
	require.Equal(t, x2x3.PayloadDirectionUnknown, r.PayloadDirection(xid, msisdnTarget, media))
}
