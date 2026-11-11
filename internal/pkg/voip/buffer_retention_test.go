//go:build tap || all

package voip

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestBufferRetentionRefusalPrecedesStateMutation(t *testing.T) {
	owner := sipretention.New(1<<20, 1)
	bm := NewBufferManager(time.Minute, 100)
	t.Cleanup(bm.Close)
	require.NoError(t, bm.SetSIPRetention(owner))
	var refusal error
	require.NoError(t, bm.SetSIPRetentionErrorHandler(func(err error) { refusal = err }))
	bm.MarkCallMatched("refused", &CallMetadata{From: "alice"}, "eth0", layers.LinkTypeEthernet)
	require.ErrorIs(t, refusal, sipretention.ErrMetadataFull)
	require.Zero(t, bm.GetBufferCount())
	require.False(t, bm.IsCallMatched("refused"))
	require.Empty(t, bm.selectionRetention)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestBufferRetentionSurvivesAnalysisCloseAndConcurrentBufferClose(t *testing.T) {
	owner := sipretention.New(1<<20, 4<<20)
	cfg := DefaultConfig()
	cfg.SIPRetention = owner
	tracker := NewCallTrackerWithConfig(cfg)
	t.Cleanup(tracker.Shutdown)
	bm := NewBufferManager(time.Minute, 100)
	t.Cleanup(bm.Close)
	require.NoError(t, bm.SetSIPRetention(owner))
	payload := []byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: retained\r\nFrom: <sip:alice@example.test>\r\nTo: <sip:b@example.test>\r\nCSeq: 1 INVITE\r\nContent-Length: 4\r\n\r\nbody")
	packet := createUDPPacket(5060, 5060, payload)
	flow := newSniffSIPFlow(tracker, false, false, bm)
	analysis := flow.Analyze(sipflow.Message{Payload: payload, Envelope: &pipeline.PacketEnvelope{Data: packet.Data()}, FilterConfigured: true, Match: func(_ sharedsip.Event) bool { return true }})
	require.Equal(t, pipeline.OutcomeAccepted, analysis.Stage.Outcome, analysis.Stage.Err)
	borrowed, err := analysis.Retain()
	require.NoError(t, err)
	matched, err := bm.AddSIPResultRetained(analysis.SIP.CallID, packet, analysis.SIP, callMetadataFromSIPResult(analysis.SIP), "eth0", layers.LinkTypeEthernet, borrowed)
	borrowed.Release()
	require.NoError(t, err)
	require.False(t, matched)
	flow.Close()
	require.Positive(t, owner.Snapshot().PayloadBytes)
	callback := false
	require.True(t, bm.CheckFilterWithTypedCallback("retained", func(*CallMetadata) bool { return true }, func(_ string, sip []BufferedSIPPacket, _ []gopacket.Packet, metadata *CallMetadata, _ string, _ layers.LinkType) {
		callback = true
		require.Equal(t, "body", string(sip[0].Result.Body))
		require.Contains(t, metadata.From, "alice")
		bm.Close()
		require.Positive(t, owner.Snapshot().PayloadBytes, "callback still owns raw packet and parser/result roots after manager cleanup")
		require.Equal(t, "retained", sip[0].Result.CallID)
	}))
	require.True(t, callback)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestBufferRetentionExpiresPacketsBeforeStickySelection(t *testing.T) {
	owner := sipretention.New(1<<20, 1<<20)
	at := time.Time{}
	clock := observationclock.NewReplay()
	clock.Advance(at)
	bm := NewBufferManagerWithObservationClock(time.Second, 100, clock)
	t.Cleanup(bm.Close)
	require.NoError(t, bm.SetSIPRetention(owner))
	packet := createUDPPacket(4000, 4001, []byte("media"))
	_, err := bm.AddSIPResultRetained("expiry", packet, pipeline.SIPResult{}, &CallMetadata{From: "alice"}, "eth0", layers.LinkTypeEthernet, nil)
	require.NoError(t, err)
	store := sniffSelectionStore{mark: true, buffer: bm}
	cost, err := store.SelectionRetentionCost("expiry")
	require.NoError(t, err)
	lease, err := owner.TryReserve(cost.Payload, cost.Metadata)
	require.NoError(t, err)
	require.NoError(t, store.MarkSelectedRetained("expiry", lease))
	lease.Release()
	require.Positive(t, owner.Snapshot().PayloadBytes)
	bm.AdvanceObservation(at.Add(time.Second))
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Positive(t, owner.Snapshot().MetadataBytes)
	require.True(t, bm.IsCallMatched("expiry"))
	bm.AdvanceObservation(at.Add(bm.matchedTTL))
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestBufferRetentionRTPRefusalIsNotAcknowledged(t *testing.T) {
	owner := sipretention.New(1, 1<<20)
	bm := NewBufferManager(time.Minute, 100)
	t.Cleanup(bm.Close)
	require.NoError(t, bm.SetSIPRetention(owner))
	_, err := bm.AddSIPResultRetained("rtp", nil, pipeline.SIPResult{}, &CallMetadata{SDPBody: "m=audio 4000 RTP/AVP 0\r\n"}, "eth0", layers.LinkTypeEthernet, nil)
	require.NoError(t, err)
	var refusal error
	require.NoError(t, bm.SetSIPRetentionErrorHandler(func(err error) { refusal = err }))
	forward, accepted := bm.AddRTPPacketForEndpoints("rtp", "4000", "4001", createUDPPacket(4000, 4001, []byte("media")))
	require.False(t, forward)
	require.False(t, accepted)
	require.ErrorIs(t, refusal, sipretention.ErrPayloadFull)
	require.Zero(t, bm.buffers["rtp"].GetPacketCount())
}
