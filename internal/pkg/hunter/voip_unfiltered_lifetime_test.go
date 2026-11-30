//go:build hunter || all

package hunter

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestVoIPUnfilteredAllowDenyAllowCannotReleaseEarlierSIPOrRTP(t *testing.T) {
	const callID = "unfiltered-dialog"
	var captureAllowed atomic.Bool
	captureAllowed.Store(true)
	batches := make(chan *pipeline.PacketBatch, 8)
	manager, stamp := retiredSIPProducer(t, false, &forwarding.CapturePolicyState{}, &captureAllowed, batches)
	filter, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(filter.Close)
	manager.SetApplicationFilter(filter)
	publish := func(policy NoFilterPolicy) uint64 {
		t.Helper()
		require.NoError(t, manager.ApplyCapturePolicy(nil, func() error {
			filter.SetNoFilterPolicy(policy)
			return filter.UpdateFiltersChecked(nil)
		}))
		return stamp()
	}
	h := &Hunter{config: Config{HunterID: "sip-owner", VoIPMode: true}, packetProducer: manager, applicationFilter: filter}
	tracker := voip.NewCallTrackerWithConfig(voip.DefaultConfig())
	t.Cleanup(tracker.Shutdown)
	buffers := voip.NewBufferManager(time.Minute, 16)
	t.Cleanup(buffers.Close)
	retention := sipretention.New(1<<20, 1<<20)
	require.NoError(t, buffers.SetSIPRetention(retention))
	processor := voip.NewVoIPPacketProcessorWithContext(t.Context(), tracker, h, buffers)
	t.Cleanup(processor.Close)
	processor.SetApplicationFilter(filter)
	process := func(packet gopacket.Packet, generation uint64) {
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(packet.Data()), Length: len(packet.Data())}
		capture.StampCapturePolicy(packet, generation)
		processor.ProcessPacket(capture.PacketInfo{Packet: packet, Interface: "capture0", LinkType: layers.LinkTypeRaw})
	}
	media := func(sequence byte) gopacket.Packet {
		return serializeMediaBatchPacket(t, 45000, 19000, []byte{0x80, 0, 0, sequence, 0, 0, 0, 1, 0, 0, 0, 2})
	}

	allow := publish(NoFilterPolicyAllow)
	header := "INVITE sip:bob@example.test SIP/2.0\r\nFrom: <sip:alice@example.test>;tag=alice\r\nTo: <sip:bob@example.test>\r\nCall-ID: " + callID + "\r\n"
	early := serializeMediaBatchPacket(t, 5060, 5060, []byte(header+"CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"))
	process(early, allow)
	require.Positive(t, retention.Snapshot().PayloadBytes, "the initial SIP is waiting for SDP")
	require.Empty(t, batches)

	// Seed the exact endpoint known to the registry and the pending call buffer.
	// RTP under empty allow is independently selected, so exercise the actual
	// pre-decision media buffer after that permission has been withdrawn.
	sdp := "v=0\r\nc=IN IP4 192.0.2.10\r\nm=audio 45000 RTP/AVP 0\r\n"
	tracker.ExtractPortFromSDP(sdp, callID)
	require.False(t, buffers.AddSIPPacket(callID, nil, &voip.CallMetadata{CallID: callID, SDPBody: sdp}, "capture0", layers.LinkTypeRaw))
	deny := publish(NoFilterPolicyDeny)
	require.NotEqual(t, allow, deny)
	beforeMedia := retention.Snapshot().PayloadBytes
	process(media(1), deny)
	require.Greater(t, retention.Snapshot().PayloadBytes, beforeMedia, "the denied early RTP is retained pending the call decision")
	require.Empty(t, batches)

	renewed := publish(NoFilterPolicyAllow)
	require.NotEqual(t, deny, renewed)
	offer := fmt.Sprintf("%sCSeq: 2 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", header, len(sdp), sdp)
	finalSIP := serializeMediaBatchPacket(t, 5060, 5060, []byte(offer))
	process(finalSIP, renewed)
	require.NoError(t, processor.DrainSIP(t.Context()))
	freshRTP := media(2)
	process(freshRTP, renewed)
	require.Len(t, batches, 2)
	for _, expected := range []gopacket.Packet{finalSIP, freshRTP} {
		batch := <-batches
		require.Len(t, batch.Packets, 1)
		require.Equal(t, expected.Data(), batch.Packets[0].Data)
		require.Empty(t, batch.Packets[0].MatchedFilterIDs)
	}
	require.Zero(t, retention.Snapshot().PayloadBytes)
}
