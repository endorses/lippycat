//go:build hunter || all

package voip

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type pendingRTPMatcher struct {
	active atomic.Pointer[capturepolicy.FilterSelectionProof]
}

func (*pendingRTPMatcher) MatchPacket(gopacket.Packet) bool { return true }

func (m *pendingRTPMatcher) MatchPacketWithSelectionProof(gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	proof := *m.active.Load()
	valid, ids := m.CurrentSelection(proof)
	return valid, ids, proof
}

func (m *pendingRTPMatcher) CurrentSelection(proof capturepolicy.FilterSelectionProof) (bool, []string) {
	var ids []string
	for id, token := range proof {
		if current, ok := (*m.active.Load())[id]; ok && current == token {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return len(ids) != 0, ids
}

func TestLiveBufferedRTPRequiresOriginalOwnerAndContinuousSelection(t *testing.T) {
	original := capturepolicy.FilterSelectionProof{"identity": {1}, "survivor": {2}}
	replaced := capturepolicy.FilterSelectionProof{"identity": {3}}
	overlap := capturepolicy.FilterSelectionProof{"new": {4}, "survivor": {2}}
	for _, tc := range []struct {
		name                    string
		original, published     capturepolicy.FilterSelectionProof
		observation, decision   uint64
		reuseBefore, reuseAfter bool
		wantInherited           []string
	}{
		{"first decision within generation", nil, replaced, 1, 1, false, false, []string{"identity"}},
		{"first decision in new generation", nil, replaced, 1, 2, false, false, nil},
		{"unstamped pending decision", nil, replaced, 0, 0, false, false, nil},
		{"removed and readded identity", original, replaced, 1, 2, false, false, nil},
		{"only original surviving identity", original, overlap, 1, 2, false, false, []string{"survivor"}},
		{"call and endpoint reused before media", original, original, 1, 1, true, false, nil},
		{"call and endpoint reused after media", original, original, 1, 1, false, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const callID = "policy-call"
			sdp := "v=0\r\nc=IN IP4 192.168.1.200\r\nm=audio 45000 RTP/AVP 0\r\n"
			owner := sipretention.New(1<<20, 1<<20)
			buffer := NewBufferManager(time.Minute, 4)
			require.NoError(t, buffer.SetSIPRetention(owner))
			t.Cleanup(buffer.Close)
			tracker := TestCallTracker(t)
			forwarder := &localProofForwarder{localRecords: make(chan localProofRecord, 4)}
			handler := NewUDPPacketHandler(tracker, forwarder, buffer)
			t.Cleanup(handler.Close)
			filter := &pendingRTPMatcher{}
			filter.active.Store(&tc.original)
			handler.SetApplicationFilter(filter)
			require.NotNil(t, tracker.GetOrCreateCallScopedAt(callID, "", layers.LinkTypeEthernet, time.Now()))
			tracker.ExtractPortFromSDP(sdp, callID)
			require.False(t, buffer.AddSIPPacket(callID, nil, &CallMetadata{CallID: callID, SDPBody: sdp}, "eth0", layers.LinkTypeEthernet))
			if len(tc.original) != 0 {
				buffer.StoreMatchedSelection(callID, nil, tc.original)
			}
			send := func(packet gopacket.Packet, generation uint64) bool {
				capture.StampCapturePolicy(packet, generation)
				info := capture.PacketInfo{Packet: packet, Interface: "eth0", LinkType: layers.LinkTypeEthernet}
				return handler.HandleUDPPacket(info, packet.TransportLayer().(*layers.UDP))
			}
			reuseCall := func() {
				tracker.registry.Remove(callID, callregistry.EndCompleted)
				tracker.registry.Upsert(callregistry.Call{CallID: callID})
				require.True(t, tracker.registry.TryAssociateEndpoint(callID, "192.168.1.200:45000"))
			}
			if tc.reuseBefore {
				reuseCall()
			}
			rtp := createUDPPacket(30000, 45000, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1})
			require.False(t, send(rtp, tc.observation))
			if tc.reuseBefore {
				require.Empty(t, buffer.buffers[callID].rtpPackets)
			} else {
				require.Len(t, buffer.buffers[callID].rtpPackets, 1)
			}
			if tc.reuseAfter {
				reuseCall()
			}
			filter.active.Store(&tc.published)
			require.True(t, send(createUDPPacket(5060, 5060, policySIPMessage("INVITE", "alice", "a")), tc.decision))
			handler.orchestrator.Close()
			close(forwarder.localRecords)
			var media []localProofRecord
			for entry := range forwarder.localRecords {
				if entry.info.Packet.TransportLayer().(*layers.UDP).DstPort == 45000 {
					media = append(media, entry)
				}
			}
			if len(tc.wantInherited) == 0 {
				require.Empty(t, media)
			} else {
				require.Len(t, media, 1)
				record := media[0]
				require.Same(t, rtp, record.info.Packet)
				require.Empty(t, record.direct)
				require.Equal(t, tc.wantInherited, record.inherited)
				require.Empty(t, record.local.Direct)
				require.Len(t, record.local.Owners, 1)
				require.NotContains(t, record.local.Owners[0], "new")
				require.True(t, record.current())
				empty := capturepolicy.FilterSelectionProof{}
				filter.active.Store(&empty)
				require.False(t, record.current())
			}
			buffer.Close()
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

func TestLiveBufferedRTPReservesOriginalEvidenceBeforeRetention(t *testing.T) {
	info := capture.PacketInfo{Packet: createUDPPacket(30000, 45000, []byte("media"))}
	packetCost, err := packetBufferCost(info.Packet)
	require.NoError(t, err)
	owner := sipretention.New(4096, packetCost.Metadata+1024)
	buffer := &CallBuffer{sipRetention: owner}
	defer buffer.releaseRetention()
	live := &retainedLiveRTPPacket{
		Packet: info.Packet, generation: 1,
		proof: capturepolicy.FilterSelectionProof{strings.Repeat("x", 4096): {1}},
	}
	require.ErrorIs(t, buffer.addRetainedRTPObservation(info, live.resolution, live), sipretention.ErrMetadataFull)
	require.Empty(t, buffer.rtpPackets)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
	live.proof = nil
	require.NoError(t, buffer.addRetainedRTPObservation(info, live.resolution, live))
	require.Len(t, buffer.rtpPackets, 1)
}

type bufferedRTPForwarded struct {
	info     capture.PacketInfo
	metadata *data.PacketMetadata
	release  func()
}

type bufferedRTPDetachedForwarder struct {
	recordingHunterForwarder
	offered chan bufferedRTPForwarded
	resume  <-chan struct{}
}

func (f *bufferedRTPDetachedForwarder) ForwardPacketInfoWithSelectionChecksContext(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, _, _ []string, _ []byte, association, authority func() bool, _ *pipeline.LocalSelectionProof, release func()) error {
	if association != nil && !association() || authority != nil && !authority() {
		release()
		return ErrDetachedPacketSelectionRejected
	}
	f.offered <- bufferedRTPForwarded{info: info, metadata: metadata, release: release}
	if metadata.GetRtp().GetSequence() == 1 {
		select {
		case <-f.resume:
		case <-ctx.Done():
			release()
			return ctx.Err()
		}
	}
	return nil
}

func TestFiniteBufferedRTPKeepsExactOriginalsAndRetentionThroughPublication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rawCallID = "buffered-file-media"
		clock := observationclock.NewReplay()
		at := time.Unix(100, 0)
		clock.Advance(at)
		releaseCapacity := make(chan struct{})
		forwarder := &bufferedRTPDetachedForwarder{offered: make(chan bufferedRTPForwarded, 2), resume: releaseCapacity}
		retention := sipretention.New(1<<20, 1<<20)
		config := DefaultConfig()
		config.SIPRetention, config.ObservationClock = retention, clock
		tracker := NewCallTrackerWithConfig(config)
		buffer := NewBufferManagerWithObservationClock(time.Minute, 4, clock)
		require.NoError(t, buffer.SetSIPRetention(retention))
		processor := NewVoIPPacketProcessorWithContext(t.Context(), tracker, forwarder, buffer)
		t.Cleanup(tracker.Shutdown)
		t.Cleanup(buffer.Close)
		t.Cleanup(processor.Close)
		processor.SetFiniteRTPPublication(true)
		handler := processor.udpHandler

		originals := make([]capture.PacketInfo, 2)
		for i := range originals {
			info := provenanceTestTCPPacket(t, 1, nil)
			info.Packet = createUDPPacket(18000, 19000, []byte{0x80, 0, 0, byte(i + 1), 0, 0, 0, 1, 0, 0, 0, 2})
			info.LinkType = layers.LinkTypeEthernet
			info.ObservationTime, info.ObservationTimeKnown = at, true
			info.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at.Add(time.Duration(i)), CaptureLength: len(info.Packet.Data()), Length: len(info.Packet.Data())}
			info.Provenance.OriginalCapture, info.Provenance.EffectiveCapture = info.Packet.Metadata().CaptureInfo, info.Packet.Metadata().CaptureInfo
			info.Provenance.OriginalLinkType, info.Provenance.EffectiveLinkType = info.LinkType, info.LinkType
			info.Provenance.PhysicalOrdinal += uint64(i)
			info.Provenance.Locator.Offset += int64(i)
			info.Provenance.Locator.Length = uint32(len(info.Packet.Data()))
			original, err := capture.NewOriginalRecord(info.Packet.Data(), info.LinkType, info.Packet.Metadata().CaptureInfo, packetview.Recipe{Version: packetview.Version})
			require.NoError(t, err)
			info.Original = original
			originals[i] = info
		}
		scope, err := handler.capturePolicy.correlationKey(originals[0])
		require.NoError(t, err)
		callID := HunterCallKey(rawCallID, scope)
		require.NotNil(t, tracker.GetOrCreateCallScopedAt(rawCallID, scope, layers.LinkTypeEthernet, at))
		sdp := "v=0\r\nc=IN IP4 192.168.1.100\r\nm=audio 18000 RTP/AVP 0\r\n"
		tracker.ExtractPortFromSDP(sdp, callID)
		require.False(t, buffer.AddSIPPacket(callID, nil, &CallMetadata{CallID: rawCallID, CorrelationKey: scope, SDPBody: sdp}, "file-input", layers.LinkTypeEthernet))
		for _, info := range originals {
			processor.ProcessPacket(info)
		}
		require.Len(t, buffer.buffers[callID].rtpPackets, 2)
		require.True(t, handler.forwardSelectedBuffer(callID, 0))
		require.Empty(t, forwarder.offered)
		require.False(t, processor.RetainsFiniteInput(), "buffered RTP is already owned by the native retention lease")

		done := make(chan error, 1)
		go func() { done <- processor.DrainFiniteRTPPublication(t.Context()) }()
		synctest.Wait()
		require.Len(t, forwarder.offered, 1)
		first := <-forwarder.offered
		require.Empty(t, done)
		require.Positive(t, retention.Snapshot().PayloadBytes)
		close(releaseCapacity)
		require.NoError(t, <-done)
		second := <-forwarder.offered
		for i, delivered := range []bufferedRTPForwarded{first, second} {
			require.Same(t, originals[i].Provenance, delivered.info.Provenance)
			require.Same(t, originals[i].Original, delivered.info.Original)
			require.Equal(t, originals[i].ObservationScope, delivered.info.ObservationScope)
			require.Equal(t, originals[i].Packet.Data(), delivered.info.Packet.Data())
			require.EqualValues(t, i+1, delivered.metadata.GetRtp().GetSequence())
			require.Equal(t, rawCallID, delivered.metadata.GetSip().GetCallId())
		}
		first.release()
		require.Positive(t, retention.Snapshot().PayloadBytes, "the other original still has producer custody")
		second.release()
		require.Zero(t, retention.Snapshot().PayloadBytes)
	})
}

type failingFiniteRTPForwarder struct {
	recordingHunterForwarder
	err error
}

func (f *failingFiniteRTPForwarder) ForwardPacketInfoWithSelectionChecksContext(context.Context, capture.PacketInfo, *data.PacketMetadata, []string, []string, []byte, func() bool, func() bool, *pipeline.LocalSelectionProof, func()) error {
	return f.err
}

func TestFiniteImmediateRTPSettlesOrRetainsPublicationFailure(t *testing.T) {
	for _, test := range []struct {
		name      string
		result    error
		collision bool
	}{
		{name: "selection withdrawal", result: ErrDetachedPacketSelectionRejected},
		{name: "failed admission", result: errors.New("forwarding capacity unavailable")},
		{name: "overlap", collision: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			forwarder := &failingFiniteRTPForwarder{err: test.result}
			buffer := NewBufferManager(time.Minute, 4)
			t.Cleanup(buffer.Close)
			processor := NewVoIPPacketProcessorWithContext(t.Context(), TestCallTracker(t), forwarder, buffer)
			t.Cleanup(processor.Close)
			processor.SetFiniteRTPPublication(true)
			original := selectedRTPPublication{info: capture.PacketInfo{Packet: createUDPPacket(18000, 19000, nil)}}
			require.True(t, processor.udpHandler.parkFiniteRTP(original))
			if test.collision {
				require.True(t, processor.udpHandler.parkFiniteRTP(original))
			}
			first := processor.DrainFiniteRTPPublication(t.Context())
			switch {
			case test.collision:
				require.ErrorContains(t, first, "overlapping finite RTP publications")
			case test.result != nil && !errors.Is(test.result, ErrDetachedPacketSelectionRejected):
				require.ErrorIs(t, first, test.result)
			default:
				require.NoError(t, first)
			}
			require.False(t, processor.RetainsFiniteInput())
			require.Equal(t, first, processor.DrainFiniteRTPPublication(t.Context()))
		})
	}
}
