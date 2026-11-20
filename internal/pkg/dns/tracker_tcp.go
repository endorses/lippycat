package dns

import (
	"encoding/binary"
	"math"
	"net/netip"
	"strings"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// TCPObservation is borrowed during ObserveTCP's synchronous callback. It is a
// completed DNS message, never a synthetic captured packet. CaptureInfo names
// the original observation supplying its final byte; native queued delivery can
// complete while a different original record is being fed. Callers retaining
// observations must copy them under their own ownership limits.
type TCPObservation struct {
	Metadata               *types.DNSMetadata
	Scope                  observationscope.Scope
	CaptureInfo            gopacket.CaptureInfo
	NetFlow, TransportFlow gopacket.Flow
	Generation             uint64
	StartSequence          reassembly.Sequence
	FrameBytes             int
}

// TCPTrackerStats describes analysis ownership/refusals, not packet loss.
type TCPTrackerStats struct {
	ActiveConnections                            int
	Completed, Refused, Invalid, Discontinuities uint64
}
type dnsTCPContext struct {
	retention      time.Time
	retentionKnown bool
	physicalKnown  bool
	ci             gopacket.CaptureInfo
	scope          observationscope.Scope
	prefix         observationscope.Scope
	namespace      string
}

func (c dnsTCPContext) GetCaptureInfo() gopacket.CaptureInfo { return c.ci }
func (c dnsTCPContext) ReassemblyNamespace() string          { return c.namespace }
func (c dnsTCPContext) OriginalCaptureTimestamp() (time.Time, bool) {
	return c.ci.Timestamp, c.physicalKnown
}

type nativeDNSTracker struct {
	owner          *QueryTracker
	assembler      *capture.TCPAssembler
	head           *dnsTCPStream
	watermark      time.Time
	watermarkKnown bool
	observe        func(TCPObservation)
	delivered      int
	fixed          uint64
}
type dnsTCPHalf struct {
	buffer   []byte
	capacity uint64
	start    reassembly.Sequence
}
type dnsTCPStream struct {
	tracker          *nativeDNSTracker
	packet           *packetStream
	lastKnown        bool
	next, previous   *dnsTCPStream
	scope            observationscope.Scope
	prefix           observationscope.Scope
	namespace        string
	netFlow, tcpFlow gopacket.Flow
	generation       uint64
	last             time.Time
	halves           [2]dnsTCPHalf
	fixed            uint64
	failed, complete bool
}
type dnsTCPFactory struct{ tracker *nativeDNSTracker }

const maxDNSFrameBytes = 65535 + 2

// ObserveTCP correlates complete validated native TCP frames. A captured SYN is
// required for admission; a partial/coalesced packet cannot manufacture native
// generation evidence. All callbacks and lifecycle operations are serialized by
// the tracker mutex; callbacks must not reenter this tracker.
func (qt *QueryTracker) ObserveTCP(scope observationscope.Scope, packet gopacket.Packet, observe func(TCPObservation)) int {
	return qt.observeTCPOriginal(scope, packet, observe, nil, capture.PacketInfo{}, nil)
}
func (qt *QueryTracker) observeTCPOriginal(scope observationscope.Scope, packet gopacket.Packet, observe func(TCPObservation), original *packetOriginal, info capture.PacketInfo, prepared *dnsTCPContext) int {
	if qt == nil || packet == nil || packet.NetworkLayer() == nil || packet.Metadata() == nil || !knownQueryScope(scope) {
		return 0
	}
	tcp, ok := packet.TransportLayer().(*layers.TCP)
	if !ok {
		return 0
	}
	network := packet.NetworkLayer().NetworkFlow()
	if _, ok := netip.AddrFromSlice(network.Src().Raw()); !ok {
		return 0
	}
	if _, ok := netip.AddrFromSlice(network.Dst().Raw()); !ok {
		return 0
	}
	var prefix observationscope.Scope
	if qt.packetOwner != nil {
		if prepared == nil || prepared.namespace == "" {
			return 0
		}
		prefix = prepared.prefix
	} else {
		var known bool
		prefix, known = queryPacketPrefix(packet)
		if !known {
			return 0
		}
	}
	qt.mu.Lock()
	defer qt.mu.Unlock()
	if qt.stopped {
		return 0
	}
	at := packet.Metadata().Timestamp
	if qt.packetOwner == nil {
		qt.advanceTCP(at)
		qt.correlator.Advance(at)
	}
	if packet.Metadata().Truncated || packet.Metadata().CaptureLength < packet.Metadata().Length || packet.Layer(layers.LayerTypeIPv6Fragment) != nil {
		return 0
	}
	if ip, ok := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok && (ip.FragOffset != 0 || ip.Flags&layers.IPv4MoreFragments != 0) {
		return 0
	}
	// Scope's LocalKey encoding has six length prefixes, five tagged integers,
	// two flags and its immutable supplied text. Encoding append replacement plus
	// final conversion and this call's context coexist before any native copy.
	temporary := queryNamespaceWorkspace(scope, prefix) + uint64(unsafe.Sizeof(dnsTCPContext{}))
	if qt.packetOwner != nil {
		temporary = 0
	}
	if !qt.correlator.reserveFraming(temporary) {
		qt.tcpStats.Refused++
		qt.failTCP(scope, prefix, packet.NetworkLayer().NetworkFlow(), tcp.TransportFlow())
		return 0
	}
	defer qt.correlator.releaseFraming(temporary)
	if qt.tcp == nil {
		fixed := uint64(unsafe.Sizeof(nativeDNSTracker{}) + unsafe.Sizeof(capture.TCPAssembler{}) + unsafe.Sizeof(reassembly.StreamPool{}) + unsafe.Sizeof(reassembly.Assembler{}) + unsafe.Sizeof(dnsTCPFactory{}))
		if !qt.correlator.reserveFraming(fixed) {
			qt.tcpStats.Refused++
			return 0
		}
		native := &nativeDNSTracker{owner: qt, fixed: fixed, watermark: qt.correlator.watermark, watermarkKnown: qt.correlator.watermarkKnown}
		native.assembler = capture.NewTCPAssembler(&dnsTCPFactory{tracker: native})
		native.assembler.SetPageRetention(native)
		qt.tcp = native
	}
	n := qt.tcp
	n.observe = observe
	n.delivered = 0
	defer func() { n.observe = nil }()
	namespace := ""
	if prepared != nil {
		namespace = prepared.namespace
	} else {
		namespace = queryNamespace(scope, prefix)
	}
	ci := packet.Metadata().CaptureInfo
	ci.AncillaryData = nil
	context := dnsTCPContext{ci: ci, scope: scope, prefix: prefix, namespace: namespace, retention: at, retentionKnown: !at.IsZero(), physicalKnown: !at.IsZero()}
	if qt.packetOwner != nil {
		context.retention, context.retentionKnown = qt.packetOwner.now, qt.packetOwner.nowKnown
		context.physicalKnown = packetPhysicalKnown(info)
	}
	qt.currentOriginal = original
	defer func() { qt.currentOriginal = nil }()
	n.assembler.AssembleWithContext(packet.NetworkLayer().NetworkFlow(), tcp, context)
	return n.delivered
}

// ObserveCapturePacket preserves packet-local metadata and original forwarding.
// Reconstructed observations only supply correlation scalars to an exact whole
// single-frame original at the same sequence; arbitrary fragments never acquire
// another record's reconstructed metadata. UDP keeps its existing validation.
func (qt *QueryTracker) ObserveCapturePacket(scope observationscope.Scope, packet gopacket.Packet, metadata *types.DNSMetadata) bool {
	if qt == nil || packet == nil {
		return false
	}
	tcp, ok := packet.TransportLayer().(*layers.TCP)
	if !ok {
		return qt.ObservePacket(scope, packet, metadata)
	}
	if metadata != nil {
		metadata.CorrelatedQuery = false
		metadata.QueryResponseTimeMs = 0
	}
	if tcp.SrcPort != 53 && tcp.DstPort != 53 {
		return false
	}
	exact := len(tcp.Payload) >= 2 && int(binary.BigEndian.Uint16(tcp.Payload[:2])) == len(tcp.Payload)-2
	sequence := reassembly.Sequence(tcp.Seq)
	if tcp.SYN {
		sequence = sequence.Add(1)
	}
	correlated := false
	qt.ObserveTCP(scope, packet, func(observation TCPObservation) {
		if metadata == nil || !exact || observation.StartSequence != sequence || observation.FrameBytes != len(tcp.Payload) || metadata.TransactionID != observation.Metadata.TransactionID || metadata.IsResponse != observation.Metadata.IsResponse || metadata.QuestionCount != observation.Metadata.QuestionCount {
			return
		}
		metadata.CorrelatedQuery = observation.Metadata.CorrelatedQuery
		metadata.QueryResponseTimeMs = observation.Metadata.QueryResponseTimeMs
		correlated = metadata.CorrelatedQuery
	})
	return correlated
}
func (qt *QueryTracker) advanceTCP(at time.Time) {
	if qt.tcp == nil {
		return
	}
	n := qt.tcp
	if !n.watermarkKnown || at.After(n.watermark) {
		n.watermarkKnown = true
		n.watermark = at
	}
	for stream := n.head; stream != nil; {
		next := stream.next
		if !stream.lastKnown && n.watermarkKnown {
			stream.lastKnown = true
			stream.last = n.watermark
		}
		if stream.lastKnown && !n.watermark.Before(stream.last.Add(qt.streamAge())) {
			stream.failWithReason("expired")
			n.assembler.CloseStream(stream.netFlow, stream.tcpFlow, stream.namespace)
		}
		stream = next
	}
}
func (qt *QueryTracker) closeTCP() {
	if qt.tcp == nil {
		return
	}
	n := qt.tcp
	n.assembler.FlushAll()
	qt.tcp = nil
	n.assembler = nil
	qt.correlator.releaseFraming(n.fixed)
}
func (qt *QueryTracker) failTCP(scope, prefix observationscope.Scope, netFlow, tcpFlow gopacket.Flow) {
	if qt.tcp == nil {
		return
	}
	for s := qt.tcp.head; s != nil; s = s.next {
		if s.scope == scope && s.prefix == prefix && ((s.netFlow == netFlow && s.tcpFlow == tcpFlow) || (s.netFlow.Reverse() == netFlow && s.tcpFlow.Reverse() == tcpFlow)) {
			s.fail()
		}
	}
}

func (f *dnsTCPFactory) New(netFlow, tcpFlow gopacket.Flow, tcp *layers.TCP, context reassembly.AssemblerContext) reassembly.Stream {
	n := f.tracker
	q := n.owner
	if tcp == nil || !tcp.SYN || q.tcpStats.ActiveConnections >= q.connectionLimit() || q.nextTCPGeneration == math.MaxUint64 {
		q.tcpStats.Refused++
		return nil
	}
	c, ok := context.(dnsTCPContext)
	if !ok {
		return nil
	}
	if c.retentionKnown && n.watermarkKnown && !c.retention.Add(q.streamAge()).After(n.watermark) {
		q.tcpStats.Refused++
		return nil
	}
	fixed := uint64(unsafe.Sizeof(dnsTCPStream{})) + uint64(reassembly.ConnectionRetentionBytes()+capture.ObservedStreamRetentionBytes()) + 2*uint64(len(c.namespace)) + uint64(c.scope.RetainedTextBytes()+c.prefix.RetainedTextBytes())
	if !q.correlator.reserveFraming(fixed) {
		q.tcpStats.Refused++
		return nil
	}
	q.nextTCPGeneration++
	s := &dnsTCPStream{tracker: n, scope: c.scope, prefix: c.prefix, namespace: strings.Clone(c.namespace), netFlow: netFlow, tcpFlow: tcpFlow, generation: q.nextTCPGeneration, last: c.retention, lastKnown: c.retentionKnown, fixed: fixed, next: n.head}
	if q.packetOwner != nil {
		s.packet = q.packetOwner.newStream(s.generation)
		if s.packet == nil {
			q.correlator.releaseFraming(fixed)
			return nil
		}
	}
	if n.head != nil {
		n.head.previous = s
	}
	n.head = s
	q.tcpStats.ActiveConnections++
	return s
}
func (s *dnsTCPStream) Accept(tcp *layers.TCP, ci gopacket.CaptureInfo, direction reassembly.TCPFlowDirection, nextSequence reassembly.Sequence, start *bool, ac reassembly.AssemblerContext) bool {
	if s.failed || s.complete {
		return false
	}
	*start = true
	at, known := ci.Timestamp, !ci.Timestamp.IsZero()
	if context, ok := ac.(dnsTCPContext); ok {
		at, known = context.retention, context.retentionKnown
		if s.packet != nil {
			if !s.tracker.owner.packetOwner.bind(s.packet, s.tracker.owner.currentOriginal, tcp, direction, nextSequence) {
				s.fail()
				return false
			}
		}
	}
	if known && (!s.lastKnown || at.After(s.last)) {
		s.last = at
		s.lastKnown = true
	}
	return true
}
func (s *dnsTCPStream) ReassembledSG(sg reassembly.ScatterGather, _ reassembly.AssemblerContext) {
	if s.failed || s.complete {
		return
	}
	direction, _, _, skip := sg.Info()
	if skip != 0 {
		s.fail()
		return
	}
	available, _ := sg.Lengths()
	if available == 0 {
		return
	}
	q := s.tracker.owner
	if !q.correlator.reserveFraming(uint64(available)) {
		q.tcpStats.Refused++
		s.failWithReason("retention_limit")
		return
	}
	defer q.correlator.releaseFraming(uint64(available))
	data := sg.Fetch(available)
	half := &s.halves[0]
	if direction == reassembly.TCPDirServerToClient {
		half = &s.halves[1]
	}
	positioned := reassembly.ForEachSequenceRange(sg, func(begin, end int, sequence reassembly.Sequence) {
		if s.failed {
			return
		}
		s.feed(half, sg, data[begin:end], begin, sequence, direction)
	})
	if !positioned {
		s.fail()
	}
}
func (s *dnsTCPStream) feed(half *dnsTCPHalf, sg reassembly.ScatterGather, input []byte, offset int, sequence reassembly.Sequence, direction reassembly.TCPFlowDirection) {
	for len(input) > 0 && !s.failed {
		target := 2
		if len(half.buffer) >= 2 {
			target = 2 + int(binary.BigEndian.Uint16(half.buffer[:2]))
			if target < 14 || target > maxDNSFrameBytes {
				s.tracker.owner.tcpStats.Invalid++
				s.fail()
				return
			}
		}
		if target > cap(half.buffer) {
			if !s.grow(half, target) {
				return
			}
		}
		take := min(len(input), target-len(half.buffer))
		if len(half.buffer) == 0 {
			half.start = sequence
		}
		half.buffer = append(half.buffer, input[:take]...)
		input = input[take:]
		offset += take
		sequence = sequence.Add(take)
		if len(half.buffer) < target || target == 2 {
			continue
		}
		ci := sg.CaptureInfo(offset - 1)
		ci.AncillaryData = nil
		s.message(half.buffer[2:], half.start, ci, direction)
		half.buffer = half.buffer[:0]
	}
}
func (s *dnsTCPStream) grow(half *dnsTCPHalf, capacity int) bool {
	q := s.tracker.owner
	if !q.correlator.reserveFraming(uint64(capacity)) {
		q.tcpStats.Refused++
		s.failWithReason("retention_limit")
		return false
	}
	next := make([]byte, len(half.buffer), capacity)
	copy(next, half.buffer)
	old := half.capacity
	half.buffer = next
	half.capacity = uint64(capacity)
	q.correlator.releaseFraming(old)
	return true
}
func (s *dnsTCPStream) fail() { s.failWithReason("integrity") }
func (s *dnsTCPStream) failWithReason(reason string) {
	if s.failed || s.complete {
		return
	}
	s.failed = true
	if s.packet != nil {
		s.packet.reason = reason
		s.tracker.owner.packetOwner.endStream(s.packet, true)
		s.packet = nil
	}
	s.tracker.owner.tcpStats.Discontinuities++
	s.tracker.owner.correlator.ForgetGeneration(s.generation)
	s.clear()
}
func (s *dnsTCPStream) clear() {
	for i := range s.halves {
		half := &s.halves[i]
		half.buffer = nil
		s.tracker.owner.correlator.releaseFraming(half.capacity)
		half.capacity = 0
	}
}
func (s *dnsTCPStream) ReassemblyDiscontinuity(reassembly.Discontinuity) { s.fail() }
func (s *dnsTCPStream) CompareRetainedOverlap(direction reassembly.TCPFlowDirection, sequence reassembly.Sequence, incoming []byte) int {
	half := &s.halves[0]
	if direction == reassembly.TCPDirServerToClient {
		half = &s.halves[1]
	}
	different := 0
	if s.packet != nil {
		different = s.tracker.owner.packetOwner.compareOriginals(s.packet, direction, sequence, incoming)
	}
	for i, value := range incoming {
		position := sequence.Add(i).Difference(half.start)
		if position <= 0 && -position < len(half.buffer) && value != half.buffer[-position] {
			different++
		}
	}
	return different
}
func (s *dnsTCPStream) ReassemblyComplete(reassembly.AssemblerContext) bool {
	if s.complete {
		return true
	}
	s.complete = true
	if s.packet != nil {
		s.tracker.owner.packetOwner.endStream(s.packet, false)
		s.packet = nil
	}
	s.clear()
	q := s.tracker.owner
	q.correlator.ForgetGeneration(s.generation)
	if s.previous != nil {
		s.previous.next = s.next
	} else {
		s.tracker.head = s.next
	}
	if s.next != nil {
		s.next.previous = s.previous
	}
	s.next, s.previous = nil, nil
	s.namespace = ""
	s.scope = observationscope.Scope{}
	s.prefix = observationscope.Scope{}
	q.correlator.releaseFraming(s.fixed)
	s.fixed = 0
	q.tcpStats.ActiveConnections--
	return true
}
func (n *nativeDNSTracker) ReservePages(count int, context reassembly.AssemblerContext) bool {
	size := reassembly.PageRetentionBytes(count)
	if size < 0 || count < 0 {
		return false
	}
	per := uint64(0)
	if c, ok := context.(dnsTCPContext); ok {
		per = uint64(unsafe.Sizeof(c)) + uint64(len(c.namespace)+c.scope.RetainedTextBytes()+c.prefix.RetainedTextBytes())
	}
	if count > 0 && per > (math.MaxUint64-uint64(size))/uint64(count) {
		return false
	}
	ok := n.owner.correlator.reserveFraming(uint64(size) + uint64(count)*per)
	if !ok {
		n.owner.tcpStats.Refused++
	}
	return ok
}
func (n *nativeDNSTracker) ReleasePages(count int, context reassembly.AssemblerContext) {
	size := reassembly.PageRetentionBytes(count)
	if size < 0 {
		panic("invalid DNS page release")
	}
	per := uint64(0)
	if c, ok := context.(dnsTCPContext); ok {
		per = uint64(unsafe.Sizeof(c)) + uint64(len(c.namespace)+c.scope.RetainedTextBytes()+c.prefix.RetainedTextBytes())
	}
	n.owner.correlator.releaseFraming(uint64(size) + uint64(count)*per)
}

func (s *dnsTCPStream) message(wire []byte, start reassembly.Sequence, ci gopacket.CaptureInfo, direction reassembly.TCPFlowDirection) {
	if !ValidateWire(wire) {
		s.tracker.owner.tcpStats.Invalid++
		s.failWithReason("invalid")
		return
	}
	// The existing raw parser is reused after full structural validation. DNS
	// names expand to at most255 bytes; a projected answer has at most two names.
	// Each name's label vector has at most128 slots (two string-table generations
	// plus replacements), sanitized strings need3x bytes, and joined text coexists.
	// Per-answer 16KiB covers those vectors/text plus format primitive scratch;
	// raw RDATA/UTF8 conversions use at most32 times disjoint wire bytes.
	answers := uint64(binary.BigEndian.Uint16(wire[6:8]))
	workspace := uint64(8192) + uint64(len(wire))*32 + answers*(16<<10)
	q := s.tracker.owner
	if !q.correlator.reserveFraming(workspace) {
		q.tcpStats.Refused++
		s.failWithReason("retention_limit")
		return
	}
	defer q.correlator.releaseFraming(workspace)
	metadata := NewParser().ParseRaw(wire)
	if metadata == nil {
		s.fail()
		return
	}
	identity, count, valid := QuestionIdentity(wire)
	if !valid {
		s.fail()
		return
	}
	netFlow, tcpFlow := s.netFlow, s.tcpFlow
	if direction == reassembly.TCPDirServerToClient {
		netFlow, tcpFlow = netFlow.Reverse(), tcpFlow.Reverse()
	}
	source, _ := netip.AddrFromSlice(netFlow.Src().Raw())
	destination, _ := netip.AddrFromSlice(netFlow.Dst().Raw())
	sourcePort := binary.BigEndian.Uint16(tcpFlow.Src().Raw())
	destinationPort := binary.BigEndian.Uint16(tcpFlow.Dst().Raw())
	input := CorrelationInput{Scope: s.namespace, Transport: 6, Source: netip.AddrPortFrom(source, sourcePort), Destination: netip.AddrPortFrom(destination, destinationPort), Generation: s.generation, ID: metadata.TransactionID, Opcode: wire[2] >> 3 & 15, QuestionIdentity: identity, QuestionCount: count, Response: metadata.IsResponse, ObservedAt: ci.Timestamp}
	var result CorrelationResult
	if q.packetOwner != nil {
		input.TimestampKnown = q.packetOwner.framePhysicalKnown(s.packet, direction, start, len(wire)+2)
		if !input.TimestampKnown {
			input.ObservedAt = time.Time{}
		}
		result = q.correlator.observe(input, false)
	} else {
		result = q.correlator.Observe(input)
	}
	metadata.CorrelatedQuery = result.Correlated
	metadata.QueryResponseTimeMs = result.RTT.Milliseconds()
	if s.packet != nil {
		message := PacketMessage{Wire: wire, Metadata: metadata, Generation: s.generation, Direction: direction, StartSequence: start, FrameBytes: len(wire) + 2, CaptureInfo: ci, TimestampKnown: input.TimestampKnown, ObservationScope: s.scope, CheckedEncapsulationScope: s.prefix}
		if !q.packetOwner.queueFrame(s.packet, message, workspace) {
			s.fail()
			return
		}
	}
	q.tcpStats.Completed++
	s.tracker.delivered++
	if s.tracker.observe != nil {
		s.tracker.observe(TCPObservation{Metadata: metadata, Scope: s.scope, CaptureInfo: ci, NetFlow: netFlow, TransportFlow: tcpFlow, Generation: s.generation, StartSequence: start, FrameBytes: len(wire) + 2})
	}
}

func (q *QueryTracker) connectionLimit() int {
	if q.packetOwner != nil {
		return q.packetOwner.cfg.MaxSessions
	}
	return q.correlator.config.MaxPending
}

func (q *QueryTracker) streamAge() time.Duration {
	if q.packetOwner != nil {
		return q.packetOwner.cfg.MaxAge
	}
	return q.correlator.config.MaxAge
}
