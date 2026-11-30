//go:build hunter || all

package voip

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync/atomic"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// The drained call buffer and its selection stay charged to the same native
// owner until all forwarded originals have settled at producer admission.
type bufferedRTPPublication struct {
	refs            atomic.Int64
	packets         []gopacket.Packet
	callID          string
	proof           capturepolicy.FilterSelectionProof
	releasePackets  func()
	selectionLease  *sipretention.Lease
	descriptorLease *sipretention.Lease
}

func (work *bufferedRTPPublication) release() {
	if work.refs.Add(-1) == 0 {
		work.releasePackets()
		work.selectionLease.Release()
		work.descriptorLease.Release()
	}
}

func (h *UDPPacketHandler) forwardSelectedBuffer(callID string, decisionGeneration uint64) bool {
	// Analyze already selected this call using direct or retained evidence.
	matched := func(*CallMetadata) bool { return true }
	h.finiteRTP.mu.Lock()
	finite := h.finiteRTP.enabled
	h.finiteRTP.mu.Unlock()
	if !finite {
		return h.bufferMgr.CheckFilterWithCallback(callID, matched, func(id string, packets []gopacket.Packet, metadata *CallMetadata, iface string, link layers.LinkType) {
			h.forwardBufferedPackets(id, packets, h.takeAnalyses(id), metadata, iface, link, decisionGeneration)
			h.tracker.ExtractPortFromSDP(metadata.SDPBody, id)
		})
	}
	return h.bufferMgr.checkFilterWithOwnedCallback(callID, matched, func(id string, sip []BufferedSIPPacket, rtp []gopacket.Packet, metadata *CallMetadata, _ string, _ layers.LinkType, release func()) {
		for i, analysis := range h.takeAnalyses(id) {
			if i < len(sip) && analysis.Stage.Outcome == pipeline.OutcomeAccepted {
				h.orchestrator.Dispatch(analysis)
			}
			analysis.Discard()
		}
		h.tracker.ExtractPortFromSDP(metadata.SDPBody, id)
		h.parkBufferedRTP(id, rtp, release)
	})
}

// A packet waiting for its first call decision may inherit signalling learned
// in the same capture generation. Once it has call evidence, only those original
// alternatives may qualify it, even when the same live call learns new ones.
func (bm *BufferManager) bufferedMediaSelection(resolution callregistry.MediaResolution, source, destination string, live *retainedLiveRTPPacket, decisionGeneration uint64) ([]string, *pipeline.LocalSelectionProof, func() bool) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.expireLocked()
	callID := mediaResolutionKey(resolution)
	proof := bm.selectionProofs[callID]
	if live != nil {
		if live.resolution != resolution {
			return nil, nil, nil
		}
		if len(live.proof) != 0 {
			proof = live.proof
		} else if live.generation != decisionGeneration || (live.generation == 0 && bm.selectionMatcher != nil) {
			return nil, nil, nil
		}
	}
	var ids []string
	if bm.selectionMatcher != nil {
		var valid bool
		valid, ids = bm.selectionMatcher.CurrentSelection(proof)
		if !valid {
			return nil, nil, nil
		}
	} else {
		ids = append([]string(nil), bm.matchedIDs[callID]...)
	}
	var local *pipeline.LocalSelectionProof
	if len(proof) != 0 {
		local = &pipeline.LocalSelectionProof{Owners: []pipeline.SelectionTokenSet{pipeline.SelectionTokenSet(proof)}}
	}
	return ids, local, bm.mediaSelectionCheck(resolution, source, destination, proof)
}

func (h *UDPPacketHandler) parkBufferedRTP(callID string, packets []gopacket.Packet, release func()) {
	if len(packets) == 0 {
		release()
		return
	}
	owner := &h.finiteRTP
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.pending.info.Packet != nil || owner.buffered != nil {
		owner.failLocked(errors.New("overlapping finite RTP publications"))
		release()
		return
	}
	bm := h.bufferMgr
	bm.mu.Lock()
	proof := bm.selectionProofs[callID]
	selection, err := bm.evidenceRetention[callID].Retain()
	descriptor, descriptorErr := bm.sipRetention.TryReserve(0, uint64(unsafe.Sizeof(bufferedRTPPublication{})))
	bm.mu.Unlock()
	if err = errors.Join(err, descriptorErr); err != nil {
		selection.Release()
		descriptor.Release()
		release()
		owner.failLocked(fmt.Errorf("retain selected buffered RTP: %w", err))
		return
	}
	work := &bufferedRTPPublication{
		packets: packets, callID: callID, proof: proof, releasePackets: release,
		selectionLease: selection, descriptorLease: descriptor,
	}
	work.refs.Store(1)
	owner.buffered = work
}

func (h *UDPPacketHandler) publishBufferedRTP(ctx context.Context, work *bufferedRTPPublication) error {
	defer work.release()
	for _, packet := range work.packets {
		if err := h.publishBufferedRTPOriginal(ctx, work, packet); err != nil && !errors.Is(err, ErrDetachedPacketSelectionRejected) {
			return err
		}
	}
	return nil
}

func (h *UDPPacketHandler) publishBufferedRTPOriginal(ctx context.Context, work *bufferedRTPPublication, packet gopacket.Packet) error {
	retained, ok := packet.(*retainedFileRTPPacket)
	if !ok {
		return errors.New("buffered RTP has no owned file provenance")
	}
	resolution := retained.resolution
	udp, ok := packet.TransportLayer().(*layers.UDP)
	if !ok || packet.NetworkLayer() == nil || mediaResolutionKey(resolution) != work.callID {
		return ErrDetachedPacketSelectionRejected
	}
	flow := packet.NetworkLayer().NetworkFlow()
	source := hunterEndpointKey(net.JoinHostPort(flow.Src().String(), strconv.Itoa(int(udp.SrcPort))), resolution.CorrelationKey)
	destination := hunterEndpointKey(net.JoinHostPort(flow.Dst().String(), strconv.Itoa(int(udp.DstPort))), resolution.CorrelationKey)
	bm := h.bufferMgr
	current := func() bool {
		bm.mu.Lock()
		defer bm.mu.Unlock()
		bm.expireLocked()
		if !bm.currentResolutionLocked(resolution, source, destination) || !bm.matchedValidLocked(work.callID) {
			return false
		}
		if bm.selectionMatcher != nil {
			valid, _ := bm.selectionMatcher.CurrentSelection(work.proof)
			return valid
		}
		return true
	}
	if !current() {
		return ErrDetachedPacketSelectionRejected
	}
	metadata := bufferedRTPMetadata(packet, resolution.CallID)
	if metadata == nil {
		return ErrDetachedPacketSelectionRejected
	}
	if h.admission != nil {
		h.admission.RecordAttributedMediaScope(resolution.CallID, resolution.CorrelationKey, resolution.Lifetime)
		if completeCorrelationPacket(packet) {
			h.admission.RecordAttributedPacketScope(resolution.CallID, resolution.CorrelationKey, resolution.Lifetime, packet.Data())
		}
	}
	var local *pipeline.LocalSelectionProof
	if len(work.proof) != 0 {
		local = &pipeline.LocalSelectionProof{Owners: []pipeline.SelectionTokenSet{pipeline.SelectionTokenSet(work.proof)}}
	}
	work.refs.Add(1)
	return forwardPacketInfoWithSelectionChecksContext(ctx, h.forwarder, retained.info, metadata, nil,
		bm.MatchedFilterIDsForResolution(resolution, source, destination), nil, current, nil, local, work.release)
}

func bufferedRTPMetadata(packet gopacket.Packet, callID string) *data.PacketMetadata {
	udp, ok := packet.Layer(layers.LayerTypeUDP).(*layers.UDP)
	if !ok || len(udp.Payload) < 12 || udp.Payload[0]>>6 != 2 {
		return nil
	}
	payload := udp.Payload
	return &data.PacketMetadata{
		Sip: &data.SIPMetadata{CallId: callID},
		Rtp: &data.RTPMetadata{
			Ssrc: binary.BigEndian.Uint32(payload[8:12]), PayloadType: uint32(payload[1] & 0x7F),
			Sequence: uint32(binary.BigEndian.Uint16(payload[2:4])), Timestamp: binary.BigEndian.Uint32(payload[4:8]),
		},
	}
}
