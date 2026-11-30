//go:build hunter || all

package voip

import (
	"bytes"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type pendingDialogMatcher struct{ *pendingRTPMatcher }

func (m *pendingDialogMatcher) MatchPacketWithSelectionProof(p gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	id := "new"
	if bytes.Contains(p.Data(), []byte("alice")) {
		id = "old"
	} else if !bytes.Contains(p.Data(), []byte("bill")) {
		return false, nil, nil
	}
	return true, []string{id}, capturepolicy.FilterSelectionProof{id: (*m.active.Load())[id]}
}

func TestReusedPendingDialogCannotLendSIPSelectionToImmediateMedia(t *testing.T) {
	const callID = "policy-call"
	buffers := NewBufferManager(time.Minute, 10)
	t.Cleanup(buffers.Close)
	tracker := TestCallTracker(t)
	sink := &localProofForwarder{localRecords: make(chan localProofRecord, 10)}
	h := NewUDPPacketHandler(tracker, sink, buffers)
	t.Cleanup(h.Close)
	f := &pendingDialogMatcher{&pendingRTPMatcher{}}
	active := capturepolicy.FilterSelectionProof{"old": {1}, "new": {2}}
	f.active.Store(&active)
	h.SetApplicationFilter(f)
	send := func(p gopacket.Packet) bool {
		capture.StampCapturePolicy(p, 1)
		return h.HandleUDPPacket(capture.PacketInfo{Packet: p, Interface: "eth0", LinkType: layers.LinkTypeEthernet}, p.TransportLayer().(*layers.UDP))
	}
	raw := policySIPMessage("INVITE", "alice", "prior")
	raw = append(bytes.Clone(raw[:bytes.Index(raw, []byte("Content-Type:"))]), []byte("Content-Length: 0\r\n\r\n")...)
	require.False(t, send(createUDPPacket(5060, 5060, raw)))
	require.Contains(t, buffers.frozenSelectionProof(callID), "old")
	removed, err := tracker.removeCall(callID)
	require.NoError(t, err)
	require.True(t, removed)
	require.False(t, send(createUDPPacket(5060, 5060, policySIPMessage("INVITE", "unselected", "unrelated"))))
	_, exists := tracker.registry.Call(callID)
	require.False(t, exists, "a withdrawn call must not supply sticky selection to a new unselected dialog")
	require.True(t, send(createUDPPacket(5060, 5060, policySIPMessage("INVITE", "bill", "fresh"))))
	rtp := createUDPPacket(30000, 45000, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1})
	require.True(t, send(rtp))
	h.orchestrator.Close()
	close(sink.localRecords)
	var media, signalling int
	for msg := range sink.localRecords {
		if msg.info.Packet.TransportLayer().(*layers.UDP).DstPort != 45000 {
			signalling++
			require.Contains(t, string(msg.info.Packet.Data()), "bill")
			require.Equal(t, []string{"new"}, msg.direct)
			require.Empty(t, msg.inherited)
			continue
		}
		media++
		require.Equal(t, []string{"new"}, msg.inherited)
	}
	require.Equal(t, 1, signalling)
	require.Equal(t, 1, media)
}
