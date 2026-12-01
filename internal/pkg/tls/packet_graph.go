//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"fmt"
	"math"
	"sync/atomic"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket/layers"
)

func (p *PacketProcessor) retain(info capture.PacketInfo, payload int) (*packetOriginal, error) {
	metadata, ok := tlsOriginalMetadataSize(info)
	if !ok {
		return nil, fmt.Errorf("unsupported TLS original metadata")
	}
	cost := uint64(unsafe.Sizeof(packetOriginal{})) + uint64(unsafe.Sizeof(atomic.Int64{})) + metadata + uint64(len(info.Packet.Data())) + uint64((payload+7)/8)
	if cost < metadata || p.cfg.MaxPackets > 0 && p.retained.Load() >= int64(p.cfg.MaxPackets) || !p.reserve(cost) {
		return nil, fmt.Errorf("TLS original reservation refused")
	}
	refund := true
	defer func() {
		if refund {
			p.release(cost)
		}
	}()
	budget, err := p.provider.TLSPacketSnapshotBudget(info, p.available())
	if err != nil || budget < 0 || !p.reserve(uint64(budget)) {
		return nil, fmt.Errorf("TLS snapshot reservation refused")
	}
	cost += uint64(budget)
	snapshot, err := p.provider.SnapshotTLSPacket(info, budget)
	if err != nil || snapshot == nil || snapshot.Bytes() < 0 || snapshot.Bytes() > budget {
		return nil, fmt.Errorf("TLS snapshot exceeds reservation")
	}
	p.release(uint64(budget - snapshot.Bytes()))
	cost -= uint64(budget - snapshot.Bytes())
	owned, valid := cloneTLSOriginal(info, uint64(len(info.Packet.Data()))+metadata, metadata)
	if !valid {
		return nil, fmt.Errorf("TLS original changed during clone")
	}
	o := &packetOriginal{info: owned, snapshot: snapshot, payload: payload, refs: 1, charge: cost, quota: p.quota, retained: p.retained, coverage: make([]byte, (payload+7)/8)}
	if p.rawTail != nil {
		p.rawTail.next = o
	} else {
		p.rawHead = o
	}
	p.rawTail = o
	p.retained.Add(1)
	refund = false
	return o, nil
}
func (o *packetOriginal) releaseRef() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refs--
	if o.refs != 0 {
		return
	}
	o.info = capture.PacketInfo{}
	o.snapshot = nil
	o.coverage = nil
	o.quota.release(o.charge)
	o.charge = 0
	o.retained.Add(-1)
	o.retained = nil
	o.quota = nil
}
func (p *PacketProcessor) publish(o *packetOriginal, owners []PacketMessageProof) {
	probe := owners == nil && !o.terminal && (o.covered < o.payload || o.pending)
	if o.published || o.discarded {
		return
	}
	overhead := int(unsafe.Sizeof(packetRelease{})) + 2*int(unsafe.Sizeof(uintptr(0))) + int(unsafe.Sizeof(data.PacketMetadata{})) + 2*45
	if !p.reserve(uint64(overhead)) {
		if probe {
			o.independentTried = false
		} else {
			p.publicationRefused(o, "selection_limit")
		}
		return
	}
	workspace := uint64(overhead)
	defer func() { p.release(workspace) }()
	budget, err := p.provider.TLSOriginalOwnersBudget(o.snapshot, len(owners), p.available())
	if err != nil || budget < 0 || !p.reserve(uint64(budget)) {
		if probe {
			o.independentTried = false
		} else {
			p.publicationRefused(o, "selection_limit")
		}
		return
	}
	contribution, err := p.provider.SelectTLSOriginalOwners(o.snapshot, owners, budget)
	if err != nil || contribution.Bytes < 0 || contribution.Bytes > budget {
		p.release(uint64(budget))
		if probe {
			o.independentTried = false
		} else {
			p.publicationRefused(o, "selection_limit")
		}
		return
	}
	if contribution.ForwardRetained == nil {
		p.release(uint64(budget))
		return
	}
	// Proof and original have distinct lifetimes: detached producer custody may
	// finish before pending semantic ranges, or outlive the native stream.
	p.release(uint64(budget - contribution.Bytes))
	o.mu.Lock()
	o.refs++
	o.mu.Unlock()
	metadata := packetFlowMetadata(o.info.Packet)
	if len(owners) == 1 && owners[0] != nil {
		if tcp, ok := o.info.Packet.TransportLayer().(*layers.TCP); ok && len(tcp.Payload) > 5 {
			metadataReserve, _ := HandshakeRetentionBytes(tcp.Payload[5:])
			// Existing exact-packet parser remains authoritative for projection. A
			// split/coalesced original always gets only transport metadata.
			if p.reserve(metadataReserve) {
				workspace += metadataReserve
				if decoded := NewParser().ParsePacketHello(o.info.Packet); decoded != nil {
					if metadata == nil {
						metadata = &data.PacketMetadata{}
					}
					projection := packetProjectionBytes(decoded)
					if p.reserve(projection) {
						workspace += projection
						metadata.Tls = MetadataToProto(decoded)
						metadata.Protocol = "TLS"
					}
				}
			}
		}
	}
	// Transfer the release descriptor's reservation as well as the provider
	// proof, retaining both until producer sealing/rejection retires custody.
	releaseCost := uint64(unsafe.Sizeof(packetRelease{})) + 2*uint64(unsafe.Sizeof(uintptr(0)))
	if !p.reserve(releaseCost) {
		o.releaseRef()
		p.release(uint64(contribution.Bytes))
		if probe {
			o.independentTried = false
		} else {
			p.publicationRefused(o, "selection_limit")
		}
		return
	}
	retained := &packetRelease{quota: p.quota, original: o, charge: uint64(contribution.Bytes) + releaseCost}
	if p.finitePublish && contribution.ForwardDetached != nil {
		p.publication = packetPublication{
			original: o, metadata: metadata, forward: contribution.ForwardDetached,
			retained: retained, workspace: workspace, resolved: !probe,
		}
		workspace = 0
		return
	}
	p.settlePublication(o, retained, contribution.ForwardRetained(o.info, metadata, func() bool { return true }, retained.release))
}
func (p *PacketProcessor) retireReady() {
	if p.publication.original != nil {
		return
	}
	// Publication advances only through resolved original observations. An
	// independently selected head can advance early while keeping its semantic
	// reference; later completed flows never overtake an unresolved predecessor.
	for o := p.rawHead; o != nil; o = o.next {
		if o.ordered {
			continue
		}
		ready := o.terminal || o.covered >= o.payload && !o.pending
		if !ready {
			if !o.independentTried {
				o.independentTried = true
				p.publish(o, nil)
				if p.publication.original != nil {
					break
				}
			}
			if o.discarded {
				o.ordered = true
				continue
			}
			if !o.published {
				break
			}
			o.ordered = true
			continue
		}
		p.resolveOriginal(o)
		if p.publication.original != nil {
			break
		}
		p.retireResolvedOriginal(o)
	}
	p.releaseRetiredOriginals()
}

func (p *PacketProcessor) retireResolvedOriginal(o *packetOriginal) {
	if o.failed || o.covered < o.payload {
		p.originalFailure(o)
	}
	o.ordered = true
}

func (p *PacketProcessor) releaseRetiredOriginals() {
	for link := &p.rawHead; *link != nil; {
		o := *link
		if !o.ordered || !o.terminal && (o.covered < o.payload || o.pending) {
			link = &o.next
			continue
		}
		*link = o.next
		if p.rawTail == o {
			p.rawTail = nil
			for last := p.rawHead; last != nil; last = last.next {
				p.rawTail = last
			}
		}
		o.next = nil
		if s := o.stream; s != nil {
			for entry := &s.originals; *entry != nil; entry = &(*entry).streamNext {
				if *entry == o {
					*entry = o.streamNext
					break
				}
			}
		}
		o.stream = nil
		o.streamNext = nil
		for o.edges != nil {
			edge := o.edges
			o.edges = edge.next
			proof := edge.proof
			edge.proof = nil
			edge.next = nil
			proof.refs--
			if proof.refs == 0 {
				proof.value = nil
				proof.ranges = nil
				p.release(proof.charge)
			}
			p.release(uint64(unsafe.Sizeof(packetEdge{})))
		}
		o.releaseRef()
	}
	for link := &p.streams; *link != nil; {
		s := *link
		if !s.terminal || !s.nativeDone || s.originals != nil {
			link = &s.next
			continue
		}
		if s.failed && !s.reported {
			p.fault(s.reason, 0)
			s.reported = true
		}
		// Completed frame jobs have already drained before this method runs.
		*link = s.next
		s.next = nil
		p.release(s.charge)
		s.charge = 0
		s.namespace = ""
		s.owner = nil
	}
}
func (p *PacketProcessor) compareOriginals(s *packetStream, direction reassembly.TCPFlowDirection, sequence reassembly.Sequence, incoming []byte) int {
	different := 0
	for o := s.originals; o != nil; o = o.streamNext {
		if o.direction != direction || o.payload == 0 {
			continue
		}
		tcp, ok := o.info.Packet.TransportLayer().(*layers.TCP)
		if !ok {
			continue
		}
		offset := sequence.Difference(o.sequence)
		lo, hi := max(0, offset), min(len(incoming), offset+len(tcp.Payload))
		for i := lo; i < hi; i++ {
			if incoming[i] != tcp.Payload[i-offset] {
				different++
			}
		}
	}
	return different
}

type packetRelease struct {
	done     atomic.Bool
	quota    *packetQuota
	original *packetOriginal
	charge   uint64
}

func (r *packetRelease) release() {
	if r.done.CompareAndSwap(false, true) {
		r.original.releaseRef()
		r.original = nil
		r.quota.release(r.charge)
		r.quota = nil
	}
}

func (p *PacketProcessor) resolveOriginal(o *packetOriginal) {
	if o.discarded {
		return
	}
	count := 0
	for edge := o.edges; edge != nil; edge = edge.next {
		count++
	}
	// One nil owner records an unfinished/failed part. No completed frame can
	// authorize the rest of a coalesced indivisible original.
	if o.failed || o.covered < o.payload || o.unavailable {
		count++
	}
	size := uint64(count) * uint64(unsafe.Sizeof(PacketMessageProof(nil)))
	if p.reserve(size) {
		owners := make([]PacketMessageProof, count)
		i := 0
		for edge := o.edges; edge != nil; edge = edge.next {
			owners[i] = edge.proof.value
			i++
		}
		p.publish(o, owners)
		clear(owners)
		owners = nil
		p.release(size)
	} else {
		p.publicationRefused(o, "selection_limit")
	}

}

func packetPhysicalKnown(info capture.PacketInfo) bool {
	if info.Provenance != nil && info.Provenance.Context.TimestampMissing {
		return false
	}
	return capture.ExpiryClockDomain(info) != 0 || info.Packet != nil && !info.Packet.Metadata().Timestamp.IsZero()
}

func (p *PacketProcessor) originalFailure(o *packetOriginal) {
	if o.lossReported {
		return
	}
	reason := o.reason
	if reason == "" {
		reason = "incomplete"
	}
	if o.stream != nil && o.stream.reason != "" {
		reason = o.stream.reason
	}
	count := uint64(0)
	if !o.published && !o.selectionRejected {
		count = 1
	}
	p.fault(reason, count)
	o.lossReported = true
	if o.stream != nil {
		o.stream.reported = true
	}
}
func (p *PacketProcessor) publicationRefused(o *packetOriginal, reason string) {
	o.discarded = true
	o.failed = true
	o.terminal = true
	o.reason = reason
	if o.stream != nil {
		o.stream.fail(reason)
	}
	p.originalFailure(o)
}

func (o *packetOriginal) cover(lo, hi int) {
	for i := max(0, lo); i < min(o.payload, hi); i++ {
		mask := byte(1 << uint(i&7))
		if o.coverage[i>>3]&mask == 0 {
			o.coverage[i>>3] |= mask
			o.covered++
		}
	}
}
func (o *packetOriginal) intersects(ranges []StreamRange) bool {
	for _, r := range ranges {
		lo, hi := packetIntervals(o.sequence, o.payload, r.Sequence, r.End-r.Begin)
		if lo < hi {
			return true
		}
	}
	return false
}
func (p *PacketProcessor) selectFrame(s *packetStream, message PacketMessage) {
	intersects := func(o *packetOriginal) bool {
		return o.direction == message.Direction && o.payload > 0 && o.intersects(message.Ranges)
	}
	var common PacketSelectionSnapshot
	var commonCharge uint64
	valid := !s.failed
	for o := s.originals; o != nil && valid; o = o.streamNext {
		if intersects(o) {
			if common == nil {
				common = o.snapshot
			} else {
				budget := min(common.Bytes(), o.snapshot.Bytes())
				if budget < 0 || !p.reserve(uint64(budget)) {
					valid = false
					break
				}
				next, err := common.Intersect(o.snapshot, budget)
				if err != nil || next == nil || next.Bytes() < 0 || next.Bytes() > budget {
					p.release(uint64(budget))
					valid = false
					break
				}
				common = nil
				p.release(commonCharge)
				commonCharge = uint64(next.Bytes())
				p.release(uint64(budget) - commonCharge)
				common = next
			}
		}
	}
	var value PacketMessageProof
	var proofCost uint64
	if valid && common != nil {
		budget, err := p.provider.TLSMessageProofBudget(common, p.available())
		if err != nil || budget < 0 || !p.reserve(uint64(budget)) {
			valid = false
		} else {
			value, err = p.provider.SelectTLSMessage(common, message, budget)
			if err != nil || value != nil && (value.Bytes() < 0 || value.Bytes() > budget) {
				valid = false
				value = nil
			}
			if value != nil {
				proofCost = uint64(value.Bytes())
			}
			p.release(uint64(budget) - proofCost)
		}
	}
	common = nil
	p.release(commonCharge)
	count := 0
	for o := s.originals; o != nil; o = o.streamNext {
		if intersects(o) {
			count++
		}
	}
	if count == 0 {
		p.release(proofCost)
		return
	}
	cost := uint64(unsafe.Sizeof(packetProof{})) + uint64(len(message.Ranges))*uint64(unsafe.Sizeof(StreamRange{})) + uint64(count)*uint64(unsafe.Sizeof(packetEdge{}))
	if !valid || !p.reserve(cost) {
		p.release(proofCost)
		s.fail("selection_limit")
		return
	}
	ranges := make([]StreamRange, len(message.Ranges))
	copy(ranges, message.Ranges)
	proof := &packetProof{value: value, ranges: ranges, refs: count, charge: proofCost + uint64(unsafe.Sizeof(packetProof{})) + uint64(len(ranges))*uint64(unsafe.Sizeof(StreamRange{}))}
	for o := s.originals; o != nil; o = o.streamNext {
		if intersects(o) {
			o.edges = &packetEdge{next: o.edges, proof: proof}
			for _, r := range ranges {
				lo, hi := packetIntervals(o.sequence, o.payload, r.Sequence, r.End-r.Begin)
				o.cover(lo, hi)
			}
		}
	}
	if value != nil && message.TimestampKnown && s.scope.Available() && message.Metadata.ClientHelloObserved && !message.Metadata.IsServer && p.ctx.Err() == nil {
		completion := ClientHelloCompletion{Scope: s.scope, CheckedEncapsulation: s.prefix,
			Network: s.netFlow, Transport: s.tcpFlow, CaptureTime: message.CaptureInfo.Timestamp,
			Replay: p.clock.Replay(), Metadata: message.Metadata}
		if message.Direction == reassembly.TCPDirServerToClient {
			completion.Network = completion.Network.Reverse()
			completion.Transport = completion.Transport.Reverse()
		}
		p.provider.(ClientHelloObserver).ObserveTLSClientHello(value, completion)
	}
}
func (p *PacketProcessor) queueMessage(s *packetStream, direction reassembly.TCPFlowDirection, m StreamMessage[packetContext]) bool {
	work, ok := HandshakeRetentionBytes(m.Handshake)
	if !ok {
		return false
	}
	count := 0
	m.VisitRanges(func(StreamRange) { count++ })
	cost := work + uint64(unsafe.Sizeof(packetFrame{})) + uint64(len(m.Handshake)) + uint64(count)*uint64(unsafe.Sizeof(StreamRange{}))
	if !p.reserve(cost) {
		return false
	}
	metadata := NewParser().ParseHandshake(m.RecordVersion, m.Handshake)
	if metadata == nil {
		p.release(cost)
		s.reason = "invalid"
		return false
	}
	ranges := make([]StreamRange, 0, count)
	m.VisitRanges(func(r StreamRange) { ranges = append(ranges, r) })
	known, found := true, false
	for o := s.originals; o != nil; o = o.streamNext {
		if o.direction == direction && o.intersects(ranges) {
			found = true
			known = known && packetPhysicalKnown(o.info)
		}
	}
	handshake := make([]byte, len(m.Handshake))
	copy(handshake, m.Handshake)
	message := PacketMessage{Handshake: handshake, Metadata: metadata, Generation: s.generation, Direction: direction, Ranges: ranges, CaptureInfo: m.Context.ci, TimestampKnown: known && found}
	frame := &packetFrame{stream: s, message: message, charge: cost}
	if p.jobsTail != nil {
		p.jobsTail.next = frame
	} else {
		p.jobs = frame
	}
	p.jobsTail = frame
	return true
}
func (p *PacketProcessor) drainFrames() {
	for p.jobs != nil {
		frame := p.jobs
		p.jobs = frame.next
		if p.jobs == nil {
			p.jobsTail = nil
		}
		p.selectFrame(frame.stream, frame.message)
		frame.message = PacketMessage{}
		frame.stream = nil
		p.release(frame.charge)
	}
}
func (p *PacketProcessor) markOpaque(s *packetStream, direction reassembly.TCPFlowDirection, sequence reassembly.Sequence, length int) {
	for o := s.originals; o != nil; o = o.streamNext {
		if o.direction != direction {
			continue
		}
		lo, hi := packetIntervals(o.sequence, o.payload, sequence, length)
		if lo < hi {
			o.cover(lo, hi)
			o.unavailable = true
		}
	}
}
func (p *PacketProcessor) reconcilePending() {
	for s := p.streams; s != nil; s = s.next {
		for o := s.originals; o != nil; o = o.streamNext {
			o.pending = false
			if s.failed || s.nativeDone {
				continue
			}
			h := &s.halves[packetDirection(o.direction)]
			for _, ranges := range [][]StreamRange{h.framer.Ranges, h.framer.HeaderRanges} {
				if o.intersects(ranges) {
					o.pending = true
				}
			}
			lo, hi := packetIntervals(o.sequence, o.payload, h.start, len(h.buffer))
			if lo < hi {
				o.pending = true
			}
		}
	}
}
func packetIntervals(a reassembly.Sequence, alen int, b reassembly.Sequence, blen int) (int, int) {
	offset := a.Difference(b)
	return max(0, offset), min(alen, offset+blen)
}
func (p *PacketProcessor) bind(s *packetStream, o *packetOriginal, tcp *layers.TCP, direction reassembly.TCPFlowDirection, next reassembly.Sequence) bool {
	if o == nil || o.stream != nil {
		return true
	}
	sequence := reassembly.Sequence(tcp.Seq)
	if tcp.SYN {
		sequence = sequence.Add(1)
	}
	window := &s.windows[packetDirection(direction)]
	position := int64(0)
	if window.known {
		delta := int64(window.sequence.Difference(sequence))
		if delta > 0 && window.position > math.MaxInt64-delta || delta < 0 && window.position < math.MinInt64-delta {
			return false
		}
		position = window.position + delta
	}
	if position > math.MaxInt64-int64(o.payload) {
		return false
	}
	lo, hi := position, position+int64(o.payload)
	for old := s.originals; old != nil; old = old.streamNext {
		if old.direction == direction && old.payload > 0 {
			lo = min(lo, old.position)
			hi = max(hi, old.position+int64(old.payload))
		}
	}
	if hi > lo && hi-lo-1 >= 1<<31 {
		return false
	}
	if !window.known || position > window.position {
		*window = packetWindow{sequence: sequence, position: position, known: true}
	}
	// Bind before classifying so a refused edge allocation remains reachable for
	// deterministic stream failure/cleanup instead of losing the original owner.
	o.stream = s
	o.direction = direction
	o.sequence = sequence
	o.position = position
	if !p.classifyConsumed(s, o, next) {
		o.streamNext = s.originals
		s.originals = o
		return false
	}
	o.streamNext = s.originals
	s.originals = o
	return true
}
func (p *PacketProcessor) classifyConsumed(s *packetStream, o *packetOriginal, next reassembly.Sequence) bool {
	consumed := min(o.payload, max(0, o.sequence.Difference(next)))
	if consumed == 0 {
		return true
	}
	for old := s.originals; old != nil; old = old.streamNext {
		if old.direction != o.direction {
			continue
		}
		for e := old.edges; e != nil; e = e.next {
			if !o.intersects(e.proof.ranges) {
				continue
			}
			duplicate := false
			for own := o.edges; own != nil; own = own.next {
				if own.proof == e.proof {
					duplicate = true
					break
				}
			}
			if duplicate {
				continue
			}
			if !p.reserve(uint64(unsafe.Sizeof(packetEdge{}))) {
				return false
			}
			e.proof.refs++
			o.edges = &packetEdge{next: o.edges, proof: e.proof}
			for _, r := range e.proof.ranges {
				lo, hi := packetIntervals(o.sequence, consumed, r.Sequence, r.End-r.Begin)
				o.cover(lo, hi)
			}
		}
	}
	for i := 0; i < consumed; i++ {
		retained := false
		for old := s.originals; old != nil; old = old.streamNext {
			if old.direction != o.direction {
				continue
			}
			lo, hi := packetIntervals(o.sequence, consumed, old.sequence, old.payload)
			if i >= lo && i < hi {
				retained = true
				break
			}
		}
		if !retained {
			o.cover(i, i+1)
			o.unavailable = true
		}
	}
	return true
}
