package voip

import (
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"math"
	"reflect"
	"strings"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// SetSIPRetention binds the producer's shared allowance before buffering starts.
func (bm *BufferManager) SetSIPRetention(owner *sipretention.Owner) error {
	if owner == nil {
		return fmt.Errorf("SIP retention owner is required")
	}
	bm.mu.Lock()
	defer bm.mu.Unlock()
	if bm.retentionClosed {
		return sipretention.ErrClosed
	}
	if bm.sipRetention == owner {
		return nil
	}
	if bm.sipRetention != nil || len(bm.buffers) != 0 || len(bm.matchedCalls) != 0 || len(bm.matchedIDs) != 0 {
		return fmt.Errorf("SIP buffer retention must be bound before use")
	}
	bm.sipRetention = owner
	bm.selectionRetention = make(map[string]*sipretention.Lease)
	bm.evidenceRetention = make(map[string]*sipretention.Lease)
	return nil
}
func (bm *BufferManager) SetSIPRetentionErrorHandler(callback func(error)) error {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.onSIPRetentionError = callback
	return nil
}
func (bm *BufferManager) retentionError(err error) {
	if err == nil {
		return
	}
	bm.mu.RLock()
	callback := bm.onSIPRetentionError
	bm.mu.RUnlock()
	if callback != nil {
		callback(err)
	}
}

// bufferStateCost covers detached metadata, the call key and fixed diagnostic
// endpoint capacity. SDP parsing scratch is reserved before parsing as well.
func (bm *BufferManager) bufferStateCost(callID string, metadata *CallMetadata, iface string) (sipflow.RetentionCost, error) {
	cost := sipflow.RetentionCost{Metadata: uint64(unsafe.Sizeof(CallBuffer{})) + uint64(unsafe.Sizeof(CallMetadata{})) + uint64(len(callID)) + uint64(len(iface)) + uint64(unsafe.Sizeof("")) + uint64(unsafe.Sizeof((*CallBuffer)(nil)))}
	if bm.sdpEndpointLimit < 0 || uint64(bm.sdpEndpointLimit) > (math.MaxUint64-cost.Metadata)/(uint64(unsafe.Sizeof(""))+64) {
		return cost, sipretention.ErrTooLarge
	}
	cost.Metadata += uint64(bm.sdpEndpointLimit) * (uint64(unsafe.Sizeof("")) + 64)
	if metadata != nil {
		if extra, err := hunterEndpointCapacityCost(metadata.CorrelationKey, bm.sdpEndpointLimit); err != nil {
			return cost, err
		} else if err = cost.Add(sipflow.RetentionCost{Metadata: extra}); err != nil {
			return cost, err
		}
		for _, text := range []string{metadata.CorrelationKey, metadata.From, metadata.To, metadata.FromTag, metadata.ToTag, metadata.PAssertedIdentity, metadata.CallID, metadata.Method, metadata.CSeqMethod, metadata.ViaBranch, metadata.SDPBody} {
			if err := cost.Add(sipflow.RetentionCost{Metadata: uint64(len(text))}); err != nil {
				return cost, err
			}
		}
		if uint64(len(metadata.SDPBody)) > (math.MaxUint64-cost.Metadata)/32 {
			return cost, sipretention.ErrTooLarge
		}
		cost.Metadata += 32 * uint64(len(metadata.SDPBody))
		if uint64(len(metadata.MediaPorts)) > (math.MaxUint64-cost.Metadata)/4 {
			return cost, sipretention.ErrTooLarge
		}
		cost.Metadata += uint64(len(metadata.MediaPorts)) * 4
	}
	return cost, nil
}
func detachedCallMetadata(metadata *CallMetadata) *CallMetadata {
	if metadata == nil {
		return nil
	}
	result := *metadata
	result.From = strings.Clone(metadata.From)
	result.To = strings.Clone(metadata.To)
	result.FromTag = strings.Clone(metadata.FromTag)
	result.ToTag = strings.Clone(metadata.ToTag)
	result.PAssertedIdentity = strings.Clone(metadata.PAssertedIdentity)
	result.CallID = strings.Clone(metadata.CallID)
	result.CorrelationKey = strings.Clone(metadata.CorrelationKey)
	result.Method = strings.Clone(metadata.Method)
	result.CSeqMethod = strings.Clone(metadata.CSeqMethod)
	result.ViaBranch = strings.Clone(metadata.ViaBranch)
	result.SDPBody = strings.Clone(metadata.SDPBody)
	result.MediaPorts = make([]uint32, len(metadata.MediaPorts))
	copy(result.MediaPorts, metadata.MediaPorts)
	return &result
}
func (bm *BufferManager) reserveBufferState(callID string, metadata *CallMetadata, iface string) (*sipretention.Lease, error) {
	if bm.retentionClosed {
		return nil, sipretention.ErrClosed
	}
	if bm.sipRetention == nil {
		return nil, nil
	}
	cost, err := bm.bufferStateCost(callID, metadata, iface)
	if err != nil {
		return nil, err
	}
	return bm.sipRetention.TryReserve(cost.Payload, cost.Metadata)
}
func (bm *BufferManager) installBufferStateLocked(callID string, metadata *CallMetadata, iface string, link layers.LinkType, lease *sipretention.Lease) *CallBuffer {
	buffer := bm.buffers[callID]
	if buffer == nil {
		buffer = bm.newBuffer(callID)
		bm.buffers[buffer.callID] = buffer
	}
	buffer.mu.Lock()
	previous := buffer.stateRetention
	if bm.sipRetention != nil {
		buffer.stateRetention = lease
		buffer.metadata = detachedCallMetadata(metadata)
		buffer.interfaceName = strings.Clone(iface)
	} else {
		buffer.metadata = metadata
		buffer.interfaceName = iface
	}
	buffer.linkType = link
	buffer.mu.Unlock()
	previous.Release()
	return buffer
}

func (bm *BufferManager) SelectionRetentionCost(callID string) (sipflow.RetentionCost, error) {
	return sipflow.RetentionCost{Metadata: uint64(len(callID)) + 3*uint64(unsafe.Sizeof("")) + uint64(unsafe.Sizeof(time.Time{})) + uint64(unsafe.Sizeof(callregistry.Lifetime{})) + uint64(unsafe.Sizeof((*sipretention.Lease)(nil)))}, nil
}
func (bm *BufferManager) markSelectedRetained(callID string, lease *sipretention.Lease) error {
	owned, err := lease.Retain()
	if err != nil {
		return err
	}
	bm.mu.Lock()
	bm.expireLocked()
	bm.discardStaleMatchLocked(callID)
	defer bm.mu.Unlock()
	if bm.sipRetention != nil && (lease == nil || lease.Owner() != bm.sipRetention) {
		owned.Release()
		return sipflow.ErrRetainedInput
	}
	if bm.retentionClosed {
		owned.Release()
		return sipretention.ErrClosed
	}
	previous := bm.selectionRetention[callID]
	if bm.sipRetention != nil {
		callID = strings.Clone(callID)
		bm.selectionRetention[callID] = owned
	}
	bm.recordMatchLocked(callID)
	previous.Release()
	return nil
}
func (bm *BufferManager) releaseBufferLocked(callID string) {
	if buffer := bm.buffers[callID]; buffer != nil {
		buffer.releaseRetention()
	}
	delete(bm.buffers, callID)
}
func (bm *BufferManager) releaseSelectionLocked(callID string) {
	bm.selectionRetention[callID].Release()
	delete(bm.selectionRetention, callID)
	bm.evidenceRetention[callID].Release()
	delete(bm.evidenceRetention, callID)
}
func (cb *CallBuffer) releaseRetention() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.stateRetention.Release()
	cb.stateRetention = nil
	cb.sipCapacityRetention.Release()
	cb.sipCapacityRetention = nil
	cb.rtpCapacityRetention.Release()
	cb.rtpCapacityRetention = nil
	for i := range cb.sipPackets {
		cb.sipPackets[i].releaseRetention()
	}
	for _, lease := range cb.rtpRetention {
		lease.Release()
	}
	cb.sipPackets = nil
	cb.rtpPackets = nil
	cb.rtpRetention = nil
	cb.metadata = nil
	cb.rtpPorts = nil
	cb.interfaceName = ""
	cb.callID = ""
}
func (p *BufferedSIPPacket) releaseRetention() {
	p.Retention.Release()
	p.Retention = nil
	p.packetRetention.Release()
	p.packetRetention = nil
	p.Packet = nil
	p.Result = pipeline.SIPResult{}
}

func packetBufferCost(packet gopacket.Packet) (sipflow.RetentionCost, error) {
	if packet == nil {
		return sipflow.RetentionCost{}, nil
	}
	kind := reflect.TypeOf(packet)
	if kind.Kind() == reflect.Pointer {
		kind = kind.Elem()
	}
	cost := sipflow.RetentionCost{Payload: uint64(cap(packet.Data())), Metadata: uint64(kind.Size()) + uint64(unsafe.Sizeof(gopacket.PacketMetadata{})) + uint64(unsafe.Sizeof(BufferedSIPPacket{}))}
	p, m, ok := capture.RetainedAncillaryCosts(packet.Metadata().AncillaryData[:cap(packet.Metadata().AncillaryData)])
	if !ok {
		return cost, sipretention.ErrTooLarge
	}
	if err := cost.Add(sipflow.RetentionCost{Payload: p, Metadata: m}); err != nil {
		return cost, err
	}
	return cost, nil
}

func (cb *CallBuffer) addRetainedSIP(packet gopacket.Packet, result pipeline.SIPResult, borrowed *sipflow.RetainedResult) error {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cost, err := packetBufferCost(packet)
	if err != nil {
		return err
	}
	packetLease, err := cb.sipRetention.TryReserve(cost.Payload, cost.Metadata)
	if err != nil {
		return err
	}
	retained, err := borrowed.Retain()
	if err != nil {
		packetLease.Release()
		return err
	}
	if cb.sipRetention != nil && result.CallID != "" && (retained == nil || retained.Owner() != cb.sipRetention) {
		packetLease.Release()
		retained.Release()
		return sipflow.ErrRetainedInput
	}
	if len(cb.sipPackets) == cap(cb.sipPackets) {
		capacity := max(1, 2*cap(cb.sipPackets))
		if capacity < cap(cb.sipPackets) || uint64(capacity) > math.MaxUint64/uint64(unsafe.Sizeof(BufferedSIPPacket{})) {
			packetLease.Release()
			retained.Release()
			return sipretention.ErrTooLarge
		}
		replacement, err := cb.sipRetention.TryReserve(0, uint64(capacity)*uint64(unsafe.Sizeof(BufferedSIPPacket{})))
		if err != nil {
			packetLease.Release()
			retained.Release()
			return err
		}
		next := make([]BufferedSIPPacket, len(cb.sipPackets), capacity)
		copy(next, cb.sipPackets)
		cb.sipPackets = next
		cb.sipCapacityRetention.Release()
		cb.sipCapacityRetention = replacement
	}
	cb.sipPackets = append(cb.sipPackets, BufferedSIPPacket{Packet: packet, Result: result, Retention: retained, packetRetention: packetLease})
	return nil
}
func (cb *CallBuffer) addRetainedRTP(packet gopacket.Packet) error {
	return cb.addRetainedRTPObservation(capture.PacketInfo{Packet: packet}, callregistry.MediaResolution{}, nil)
}

func (cb *CallBuffer) addRetainedRTPObservation(info capture.PacketInfo, resolution callregistry.MediaResolution, live *retainedLiveRTPPacket) error {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cost, err := bufferedRTPRetentionCost(info, resolution)
	if err != nil {
		return err
	}
	if live != nil {
		evidence, err := live.retentionCost(info)
		if err != nil {
			return err
		}
		if err := cost.Add(evidence); err != nil {
			return err
		}
	}
	lease, err := cb.sipRetention.TryReserve(cost.Payload, cost.Metadata)
	if err != nil {
		return err
	}
	if len(cb.rtpPackets) == cap(cb.rtpPackets) {
		capacity := max(1, 2*cap(cb.rtpPackets))
		size := uint64(unsafe.Sizeof(gopacket.Packet(nil)) + unsafe.Sizeof((*sipretention.Lease)(nil)))
		if capacity < cap(cb.rtpPackets) || uint64(capacity) > math.MaxUint64/size {
			lease.Release()
			return sipretention.ErrTooLarge
		}
		replacement, err := cb.sipRetention.TryReserve(0, uint64(capacity)*size)
		if err != nil {
			lease.Release()
			return err
		}
		packets := make([]gopacket.Packet, len(cb.rtpPackets), capacity)
		copy(packets, cb.rtpPackets)
		leases := make([]*sipretention.Lease, len(cb.rtpRetention), capacity)
		copy(leases, cb.rtpRetention)
		cb.rtpPackets = packets
		cb.rtpRetention = leases
		cb.rtpCapacityRetention.Release()
		cb.rtpCapacityRetention = replacement
	}
	packet := retainRTPPacketInfo(info, resolution)
	if live != nil {
		retained := *live
		retained.info = retainedRTPInfo(info)
		retained.info.FragmentOriginals = info.FragmentOriginals
		packet = &retained
	}
	cb.rtpPackets = append(cb.rtpPackets, packet)
	cb.rtpRetention = append(cb.rtpRetention, lease)
	return nil
}

// drainRetainedTypedPackets transfers existing backing arrays to the callback;
// their claims remain live through callback return, even if janitor removes the
// call meanwhile. No copied slice can outlive a released capacity reservation.
func (cb *CallBuffer) drainRetainedTypedPackets() ([]BufferedSIPPacket, []gopacket.Packet, func(), error) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.sipRetention == nil {
		sip, rtp := cb.sipPackets, cb.rtpPackets
		cb.sipPackets = nil
		cb.rtpPackets = nil
		cb.rtpRetention = nil
		return sip, rtp, func() {}, nil
	}
	state, err := cb.stateRetention.Retain()
	if err != nil {
		return nil, nil, nil, err
	}
	sip, rtp, rtpLeases := cb.sipPackets, cb.rtpPackets, cb.rtpRetention
	sipCapacity, rtpCapacity := cb.sipCapacityRetention, cb.rtpCapacityRetention
	cb.sipPackets = nil
	cb.rtpPackets = nil
	cb.rtpRetention = nil
	cb.sipCapacityRetention = nil
	cb.rtpCapacityRetention = nil
	release := func() {
		for i := range sip {
			sip[i].releaseRetention()
		}
		for _, lease := range rtpLeases {
			lease.Release()
		}
		clear(rtp)
		clear(rtpLeases)
		sipCapacity.Release()
		rtpCapacity.Release()
		state.Release()
	}
	return sip, rtp, release, nil
}

func (bm *BufferManager) ensureSelectionRetentionLocked(callID string) error {
	if bm.sipRetention == nil || bm.selectionRetention[callID] != nil {
		return nil
	}
	cost, err := bm.SelectionRetentionCost(callID)
	if err != nil {
		return err
	}
	lease, err := bm.sipRetention.TryReserve(cost.Payload, cost.Metadata)
	if err != nil {
		return err
	}
	bm.selectionRetention[strings.Clone(callID)] = lease
	return nil
}

func (bm *BufferManager) reserveEvidenceLocked(callID string, ids []string, proof capturepolicy.FilterSelectionProof) (*sipretention.Lease, error) {
	if bm.sipRetention == nil {
		return nil, nil
	}
	cost := sipflow.RetentionCost{Metadata: 3*uint64(len(callID)) + 4*uint64(unsafe.Sizeof("")) + uint64(unsafe.Sizeof(capturepolicy.FilterSelectionProof(nil))) + 3*uint64(unsafe.Sizeof([]string(nil))) + uint64(unsafe.Sizeof((*sipretention.Lease)(nil)))}
	for _, values := range [][]string{bm.matchedIDs[callID], ids} {
		for _, id := range values {
			if err := cost.Add(sipflow.RetentionCost{Metadata: 4*uint64(unsafe.Sizeof("")) + 2*uint64(len(id))}); err != nil {
				return nil, err
			}
		}
	}
	for _, values := range []capturepolicy.FilterSelectionProof{bm.selectionProofs[callID], proof} {
		for id := range values {
			if err := cost.Add(sipflow.RetentionCost{Metadata: uint64(unsafe.Sizeof("")) + uint64(len(id)) + 32}); err != nil {
				return nil, err
			}
		}
	}
	return bm.sipRetention.TryReserve(cost.Payload, cost.Metadata)
}

func (bm *BufferManager) prepareSelectionRetention(callID string) (*sipretention.Lease, error) {
	bm.mu.Lock()
	bm.expireLocked()
	bm.discardStaleMatchLocked(callID)
	defer bm.mu.Unlock()
	if bm.retentionClosed {
		return nil, sipretention.ErrClosed
	}
	if bm.sipRetention == nil || bm.selectionRetention[callID] != nil {
		return nil, nil
	}
	cost, err := bm.SelectionRetentionCost(callID)
	if err != nil {
		return nil, err
	}
	return bm.sipRetention.TryReserve(cost.Payload, cost.Metadata)
}

// markCallMatchedOwned consumes both precreated handles on every path. All quota
// admissions precede the combined tracker/buffer observation's first mutation.
func (bm *BufferManager) markCallMatchedOwned(callID string, metadata *CallMetadata, iface string, link layers.LinkType, state, selection *sipretention.Lease) error {
	defer func() { state.Release(); selection.Release() }()
	bm.mu.Lock()
	bm.expireLocked()
	bm.discardStaleMatchLocked(callID)
	defer bm.mu.Unlock()
	if bm.retentionClosed {
		return sipretention.ErrClosed
	}
	if bm.sipRetention != nil && (state == nil || state.Owner() != bm.sipRetention) {
		return sipflow.ErrRetainedInput
	}
	if bm.sipRetention != nil && bm.selectionRetention[callID] == nil {
		if selection == nil || selection.Owner() != bm.sipRetention {
			return sipflow.ErrRetainedInput
		}
		bm.selectionRetention[strings.Clone(callID)] = selection
		selection = nil
	}
	buffer := bm.installBufferStateLocked(callID, metadata, iface, link, state)
	state = nil
	if metadata != nil && metadata.SDPBody != "" {
		for _, port := range bm.extractScopedSDPEndpoints(metadata.SDPBody, metadata.CorrelationKey) {
			if !buffer.AddRTPPort(port) {
				bm.sdpAssociationRejected++
			}
		}
	}
	buffer.SetFilterResult(true)
	bm.recordMatchLocked(callID)
	return nil
}

func (bm *BufferManager) newBuffer(callID string) *CallBuffer {
	var buffer *CallBuffer
	if bm.sipRetention == nil {
		buffer = NewCallBuffer(callID, bm.sdpEndpointLimit)
	} else {
		buffer = &CallBuffer{callID: strings.Clone(callID), rtpPortLimit: bm.sdpEndpointLimit, rtpPorts: make([]string, 0, bm.sdpEndpointLimit), sipRetention: bm.sipRetention}
	}
	buffer.createdAt = bm.observationClock.Now()
	if bm.registry != nil {
		if call, ok := bm.registry.Call(callID); ok {
			buffer.pendingOwner = call.Lifetime
		}
	}
	return buffer
}
