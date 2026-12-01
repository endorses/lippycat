package dns

import (
	"fmt"
	"math"
	"sync/atomic"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket/layers"
)

func (p *PacketProcessor) retain(info capture.PacketInfo, payload int) (*packetOriginal, error) {
	metadata, ok := dnsOriginalMetadataSize(info)
	if !ok {
		return nil, fmt.Errorf("unsupported DNS original metadata")
	}
	cost := uint64(unsafe.Sizeof(packetOriginal{})) + uint64(unsafe.Sizeof(atomic.Int64{})) + metadata + uint64(len(info.Packet.Data()))
	if cost < metadata || p.cfg.MaxPackets > 0 && p.retained.Load() >= int64(p.cfg.MaxPackets) || !p.reserve(cost) {
		return nil, fmt.Errorf("DNS original reservation refused")
	}
	refund := true
	defer func() {
		if refund {
			p.release(cost)
		}
	}()
	budget, err := p.provider.DNSPacketSnapshotBudget(info, p.available())
	if err != nil || budget < 0 || !p.reserve(uint64(budget)) {
		return nil, fmt.Errorf("DNS snapshot reservation refused")
	}
	cost += uint64(budget)
	snapshot, err := p.provider.SnapshotDNSPacket(info, budget)
	if err != nil || snapshot == nil || snapshot.Bytes() < 0 || snapshot.Bytes() > budget {
		return nil, fmt.Errorf("DNS snapshot exceeds reservation")
	}
	p.release(uint64(budget - snapshot.Bytes()))
	cost -= uint64(budget - snapshot.Bytes())
	owned, valid := cloneDNSOriginal(info, uint64(len(info.Packet.Data()))+metadata, metadata)
	if !valid {
		return nil, fmt.Errorf("DNS original changed during clone")
	}
	o := &packetOriginal{info: owned, snapshot: snapshot, payload: payload, refs: 1, charge: cost, quota: p.tracker.correlator, retained: p.retained}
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
	o.quota.releaseFraming(o.charge)
	o.charge = 0
	o.retained.Add(-1)
	o.retained = nil
	o.quota = nil
}
func (p *PacketProcessor) selectFrame(stream *packetStream, udp *packetOriginal, message PacketMessage) {
	var first *packetOriginal
	if udp != nil {
		first = udp
	} else if stream != nil {
		first = stream.originals
	}
	intersects := func(o *packetOriginal) bool {
		if udp != nil {
			return o == udp
		}
		if o.direction != message.Direction || o.payload == 0 || o.covered >= o.payload {
			return false
		}
		lo, hi := packetIntervals(o.sequence, o.payload, message.StartSequence, message.FrameBytes)
		return lo < hi
	}
	var common PacketSelectionSnapshot
	var contributor *packetOriginal
	var commonCharge uint64
	valid := true
	for o := first; o != nil; {
		if intersects(o) {
			if contributor == nil {
				contributor = o
			}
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
		if udp != nil {
			break
		}
		o = o.streamNext
	}
	var proof PacketMessageProof
	var proofCost uint64
	if valid && common != nil {
		budget, err := p.provider.DNSMessageProofBudget(common, p.available())
		if err == nil && budget >= 0 && p.reserve(uint64(budget)) {
			proof, err = p.provider.SelectDNSMessage(common, message, budget)
			if err != nil || proof != nil && (proof.Bytes() < 0 || proof.Bytes() > budget) {
				valid = false
				proof = nil
			}
			if proof != nil {
				proofCost = uint64(proof.Bytes())
			}
			p.release(uint64(budget) - proofCost)
		} else {
			valid = false
		}
	}
	if valid && stream != nil && message.TimestampKnown && contributor != nil {
		if observer, ok := p.provider.(TCPCompletionObserver); ok {
			observer.ObserveDNSTCPCompletion(common, proof, message, contributor.info)
		}
	}
	common = nil
	p.release(commonCharge)
	// Precharge all edge nodes and the shared proof box before modifying ranges.
	count := 0
	for o := first; o != nil; {
		if intersects(o) {
			count++
		}
		if udp != nil {
			break
		}
		o = o.streamNext
	}
	boxCost := uint64(unsafe.Sizeof(packetProof{}))
	edgeCost := uint64(unsafe.Sizeof(packetEdge{}))
	if count == 0 {
		p.release(proofCost)
		return
	}
	if !valid || uint64(count) > (math.MaxUint64-boxCost)/edgeCost || !p.reserve(boxCost+uint64(count)*edgeCost) {
		proof = nil
		p.release(proofCost)
		for o := first; o != nil; {
			if intersects(o) {
				o.failed = true
				o.reason = "selection_limit"
				o.terminal = true
			}
			if udp != nil {
				break
			}
			o = o.streamNext
		}
		p.fault("selection_limit", 0)
		return
	}
	shared := &packetProof{value: proof, charge: proofCost + boxCost, refs: count}
	for o := first; o != nil; {
		if intersects(o) {
			o.edges = &packetEdge{proof: shared, next: o.edges, sequence: message.StartSequence, bytes: message.FrameBytes}
			if udp != nil || o.payload == message.FrameBytes && o.sequence == message.StartSequence {
				o.exactMetadata = true
				o.correlated = message.Metadata.CorrelatedQuery
				o.rtt = message.Metadata.QueryResponseTimeMs
				o.tunneling = message.Metadata.TunnelingScore
				o.entropy = message.Metadata.EntropyScore
			}
			if udp != nil {
				o.covered = o.payload
			} else {
				lo, hi := packetIntervals(o.sequence, o.payload, message.StartSequence, message.FrameBytes)
				o.covered += hi - lo
			}
		}
		if udp != nil {
			break
		}
		o = o.streamNext
	}
}
func (p *PacketProcessor) publish(o *packetOriginal, owners []PacketMessageProof) {
	if o.published || o.discarded {
		return
	}
	overhead := int(unsafe.Sizeof(packetRelease{})) + 2*int(unsafe.Sizeof(uintptr(0))) + int(unsafe.Sizeof(data.PacketMetadata{})) + 2*45
	if !p.reserve(uint64(overhead)) {
		p.publicationRefused(o, "selection_limit")
		return
	}
	workspace := uint64(overhead)
	defer func() { p.release(workspace) }()
	budget, err := p.provider.DNSOriginalOwnersBudget(o.snapshot, len(owners), p.available())
	if err != nil || budget < 0 || !p.reserve(uint64(budget)) {
		p.publicationRefused(o, "selection_limit")
		return
	}
	contribution, err := p.provider.SelectDNSOriginalOwners(o.snapshot, owners, budget)
	if err != nil || contribution.Bytes < 0 || contribution.Bytes > budget {
		p.release(uint64(budget))
		p.publicationRefused(o, "selection_limit")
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
	metadata, _ := protocolmeta.EnrichForReassembly(o.info.Packet)
	if wire, valid := PacketWire(o.info.Packet); valid && o.exactMetadata && len(owners) == 1 && owners[0] != nil {
		metadataReserve := dnsPacketDecodeWorkspace(wire)
		if p.reserve(metadataReserve) {
			workspace += metadataReserve
			if decoded := NewParser().ParseRaw(wire); decoded != nil {
				if metadata == nil {
					metadata = &data.PacketMetadata{}
				}
				decoded.CorrelatedQuery = o.correlated
				decoded.QueryResponseTimeMs = o.rtt
				decoded.TunnelingScore = o.tunneling
				decoded.EntropyScore = o.entropy
				metadata.Dns = grpcadapter.DNSMetadataToProto(decoded)
				metadata.Protocol = "DNS"
			}
		}
	}
	// Transfer the release descriptor's reservation as well as the provider
	// proof, retaining both until producer sealing/rejection retires custody.
	releaseCost := uint64(unsafe.Sizeof(packetRelease{})) + 2*uint64(unsafe.Sizeof(uintptr(0)))
	if !p.reserve(releaseCost) {
		o.releaseRef()
		p.release(uint64(contribution.Bytes))
		p.publicationRefused(o, "selection_limit")
		return
	}
	retained := &packetRelease{quota: p.tracker.correlator, original: o, charge: uint64(contribution.Bytes) + releaseCost}
	if p.finitePublish && contribution.ForwardDetached != nil {
		p.publication = packetPublication{
			original: o, metadata: metadata, forward: contribution.ForwardDetached,
			retained: retained, workspace: workspace, resolved: o.terminal || o.covered >= o.payload,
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
	for o, next := p.rawHead, (*packetOriginal)(nil); o != nil; o = next {
		next = o.next
		if o.ordered {
			continue
		}
		ready := o.terminal || o.covered >= o.payload
		if !ready {
			if !o.independentTried {
				o.independentTried = true
				p.publish(o, nil)
				if p.publication.original != nil {
					return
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
			return
		}
		// Return a resolved predecessor's graph reservation before probing
		// an unrelated successor's independent alternative under pressure.
		p.retireResolvedOriginal(o)
	}
	for o, next := p.rawHead, (*packetOriginal)(nil); o != nil; o = next {
		next = o.next
		if o.ordered && (o.terminal || o.covered >= o.payload) {
			p.retireOriginal(o)
		}
	}
	for link := &p.streams; *link != nil; {
		s := *link
		if !s.terminal || s.originals != nil {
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
	}
}

func (p *PacketProcessor) retireResolvedOriginal(o *packetOriginal) {
	if o.failed || o.covered < o.payload {
		p.originalFailure(o)
	}
	o.ordered = true
	p.retireOriginal(o)
}

func (p *PacketProcessor) retireOriginal(o *packetOriginal) {
	for link := &p.rawHead; *link != nil; link = &(*link).next {
		if *link != o {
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
				p.release(proof.charge)
			}
			p.release(uint64(unsafe.Sizeof(packetEdge{})))
		}
		o.releaseRef()
		return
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
	quota    *Correlator
	original *packetOriginal
	charge   uint64
}

func (r *packetRelease) release() {
	if r.done.CompareAndSwap(false, true) {
		r.original.releaseRef()
		r.original = nil
		r.quota.releaseFraming(r.charge)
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

func (p *PacketProcessor) framePhysicalKnown(s *packetStream, direction reassembly.TCPFlowDirection, start reassembly.Sequence, length int) bool {
	found := false
	for o := s.originals; o != nil; o = o.streamNext {
		if o.direction != direction {
			continue
		}
		lo, hi := packetIntervals(o.sequence, o.payload, start, length)
		if lo >= hi {
			continue
		}
		found = true
		if !packetPhysicalKnown(o.info) {
			return false
		}
	}
	return found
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
		q := p.tracker
		q.mu.Lock()
		if q.tcp != nil {
			for s := q.tcp.head; s != nil; s = s.next {
				if s.packet == o.stream {
					s.failWithReason(reason)
					break
				}
			}
		}
		q.mu.Unlock()
	}
	p.originalFailure(o)
}

// classifyConsumed distinguishes retained pending evidence from intentionally
// released native history. It creates no retransmission-history table. Every
// transferred owner is still retained by an existing original and is checked
// against this new original's captured snapshot at eventual publication.
func (p *PacketProcessor) classifyConsumed(s *packetStream, o *packetOriginal, direction reassembly.TCPFlowDirection, sequence, next reassembly.Sequence) bool {
	consumed := min(o.payload, max(0, sequence.Difference(next)))
	if consumed == 0 {
		return true
	}
	for old := s.originals; old != nil; old = old.streamNext {
		if old.direction != direction {
			continue
		}
		for edge := old.edges; edge != nil; edge = edge.next {
			lo, hi := packetIntervals(sequence, consumed, edge.sequence, edge.bytes)
			if lo >= hi {
				continue
			}
			duplicate := false
			for own := o.edges; own != nil; own = own.next {
				if own.proof == edge.proof {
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
			edge.proof.refs++
			o.edges = &packetEdge{proof: edge.proof, sequence: edge.sequence, bytes: edge.bytes, next: o.edges}
			o.covered += hi - lo
		}
	}
	// Count consumed bytes that no retained original can still interpret. Prefix
	// intervals supported by a pending original remain unresolved until its frame
	// completes; gaps are known unavailable rather than an analysis failure.
	for position := 0; position < consumed; {
		end, nextStart := position, consumed
		for old := s.originals; old != nil; old = old.streamNext {
			if old.direction != direction {
				continue
			}
			lo, hi := packetIntervals(sequence, consumed, old.sequence, old.payload)
			if lo <= position && hi > position {
				end = max(end, hi)
			} else if lo > position {
				nextStart = min(nextStart, lo)
			}
		}
		if end > position {
			position = end
			continue
		}
		o.covered += nextStart - position
		o.unavailable = true
		position = nextStart
	}
	return true
}
