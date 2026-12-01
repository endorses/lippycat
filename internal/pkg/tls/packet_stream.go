//go:build cli || hunter || processor || tap || tui || all

package tls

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
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type packetContext struct {
	ci                            gopacket.CaptureInfo
	namespace                     string
	workspace                     uint64
	scope, prefix                 observationscope.Scope
	retention                     time.Time
	retentionKnown, physicalKnown bool
}

func (c packetContext) GetCaptureInfo() gopacket.CaptureInfo { return c.ci }
func (c packetContext) ReassemblyNamespace() string          { return c.namespace }
func (c packetContext) OriginalCaptureTimestamp() (time.Time, bool) {
	return c.ci.Timestamp, c.physicalKnown
}
func (p *PacketProcessor) context(info capture.PacketInfo) (packetContext, bool) {
	packet := info.Packet
	if packet.NetworkLayer() == nil || packet.Metadata() == nil {
		return packetContext{}, false
	}
	net := packet.NetworkLayer().NetworkFlow()
	if _, ok := netip.AddrFromSlice(net.Src().Raw()); !ok {
		return packetContext{}, false
	}
	if _, ok := netip.AddrFromSlice(net.Dst().Raw()); !ok {
		return packetContext{}, false
	}
	if packet.Metadata().Truncated || packet.Metadata().CaptureLength < packet.Metadata().Length {
		return packetContext{}, false
	}
	tcp, ok := packet.TransportLayer().(*layers.TCP)
	if !ok {
		return packetContext{}, false
	}
	var parent gopacket.Layer
	complete := false
	for _, layer := range packet.Layers() {
		if ip, ok := layer.(*layers.IPv4); ok && (ip.FragOffset != 0 || ip.Flags&layers.IPv4MoreFragments != 0) {
			return packetContext{}, false
		}
		if layer.LayerType() == layers.LayerTypeIPv6Fragment {
			return packetContext{}, false
		}
		if layer == tcp {
			complete = parent != nil && len(parent.LayerPayload()) == len(tcp.Contents)+len(tcp.Payload)
			break
		}
		parent = layer
	}
	if !complete {
		return packetContext{}, false
	}
	scope := info.ObservationScope
	stamp := capture.PacketObservationScope(packet)
	if scope.Available() && stamp.Available() && scope != stamp {
		return packetContext{}, false
	}
	if !scope.Available() {
		scope = stamp
	}
	// Scratch is precharged once in packetFixedBytes and serialized by ingress.
	// It stays reserved through native admission and is available on refusals.
	facts := scope.Facts()
	if facts.InterfaceName != "" && info.Interface != "" && facts.InterfaceName != info.Interface {
		return packetContext{}, false
	}
	if facts.InterfaceName == "" {
		facts.InterfaceName = info.Interface
	}
	if facts.InputFile == "" {
		facts.InputFile = info.SourcePath
	} else if info.SourcePath != "" && facts.InputFile != info.SourcePath {
		return packetContext{}, false
	}
	scope, err := observationscope.New(facts)
	if err != nil || !scope.Available() {
		return packetContext{}, false
	}
	prefix, known := capture.PacketEncapsulationScope(packet)
	if !known {
		return packetContext{}, false
	}
	if info.NativeEncapsulationScope.Available() && info.NativeEncapsulationScope != prefix {
		return packetContext{}, false
	}
	raw := []byte("tls-capture-v1\x00")
	for _, key := range []string{scope.LocalKey(), prefix.LocalKey()} {
		raw = binary.BigEndian.AppendUint32(raw, uint32(len(key)))
		raw = append(raw, key...)
	}
	raw = binary.BigEndian.AppendUint64(raw, capture.CapturePolicyGeneration(packet))
	namespace := string(raw)
	ci := packet.Metadata().CaptureInfo
	ci.AncillaryData = nil
	return packetContext{ci: ci, namespace: namespace, scope: scope, prefix: prefix, retention: p.now, retentionKnown: p.nowKnown, physicalKnown: packetPhysicalKnown(info)}, true
}

type packetFactory struct{ owner *PacketProcessor }

func (f packetFactory) New(netFlow, tcpFlow gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	p := f.owner
	c, ok := ac.(packetContext)
	if !ok || tcp == nil || !tcp.SYN || p.active >= p.cfg.MaxSessions || p.nextGeneration == math.MaxUint64 {
		return nil
	}
	cost := uint64(unsafe.Sizeof(packetStream{})) + 2*uint64(len(c.namespace)) + uint64(c.scope.RetainedTextBytes()+c.prefix.RetainedTextBytes()) + uint64(reassembly.ConnectionRetentionBytes()+capture.ObservedStreamRetentionBytes())
	if !p.reserve(cost) {
		return nil
	}
	p.nextGeneration++
	s := &packetStream{owner: p, generation: p.nextGeneration, namespace: strings.Clone(c.namespace), netFlow: netFlow, tcpFlow: tcpFlow, last: c.retention, lastKnown: c.retentionKnown, charge: cost, next: p.streams}
	if observer, ok := p.provider.(ClientHelloObserver); ok && observer.ObservesTLSClientHellos() {
		// Every packet in this native namespace has these exact physical facts.
		s.scope, s.prefix = c.scope, c.prefix
	}
	p.streams = s
	p.active++
	return s
}
func (s *packetStream) Accept(tcp *layers.TCP, _ gopacket.CaptureInfo, direction reassembly.TCPFlowDirection, next reassembly.Sequence, start *bool, ac reassembly.AssemblerContext) bool {
	if s.failed || s.nativeDone {
		return false
	}
	*start = true
	if !s.owner.bind(s, s.owner.current, tcp, direction, next) {
		s.fail("integrity")
		return false
	}
	if c, ok := ac.(packetContext); ok && c.retentionKnown && (!s.lastKnown || c.retention.After(s.last)) {
		s.last = c.retention
		s.lastKnown = true
	}
	return true
}
func packetDirection(d reassembly.TCPFlowDirection) int {
	if d == reassembly.TCPDirServerToClient {
		return 1
	}
	return 0
}
func (s *packetStream) ReassembledSG(sg reassembly.ScatterGather, _ reassembly.AssemblerContext) {
	if s.failed || s.nativeDone {
		return
	}
	direction, _, _, skip := sg.Info()
	if skip != 0 {
		s.fail("gap")
		return
	}
	available, _ := sg.Lengths()
	if available == 0 {
		return
	}
	p := s.owner
	if !p.reserve(uint64(available)) {
		s.fail("retention_limit")
		return
	}
	defer p.release(uint64(available))
	retained := len(s.halves[0].buffer) + len(s.halves[1].buffer)
	if available > s.owner.cfg.MaxApplicationBytes-retained {
		s.fail("retention_limit")
		return
	}
	data := sg.Fetch(available)
	positioned := reassembly.ForEachSequenceRange(sg, func(begin, end int, sequence reassembly.Sequence) {
		if !s.failed {
			s.feed(&s.halves[packetDirection(direction)], sg, data[begin:end], begin, sequence, direction)
		}
	})
	if !positioned {
		s.fail("integrity")
	}
}

type packetRecordRange struct {
	start reassembly.Sequence
	size  int
}

func (r packetRecordRange) RangeCount() int       { return 1 }
func (r packetRecordRange) Range(int) StreamRange { return StreamRange{0, r.size, r.start} }
func (s *packetStream) feed(h *packetHalf, sg reassembly.ScatterGather, input []byte, offset int, sequence reassembly.Sequence, direction reassembly.TCPFlowDirection) {
	for len(input) > 0 && !s.failed {
		target := 5
		if len(h.buffer) >= 5 {
			target = int(binary.BigEndian.Uint16(h.buffer[3:5])) + 5
			_, disposition := NextRecord(h.buffer, s.owner.cfg.MaxApplicationBytes)
			if disposition == StreamInvalid {
				s.fail("invalid")
				return
			}
		}
		if target > cap(h.buffer) {
			if !s.grow(h, target) {
				return
			}
		}
		take := min(len(input), target-len(h.buffer))
		retained := len(s.halves[0].buffer) + len(s.halves[1].buffer) + s.halves[0].framer.PendingBytes() + s.halves[1].framer.PendingBytes()
		if take > s.owner.cfg.MaxApplicationBytes-retained {
			s.fail("retention_limit")
			return
		}
		if len(h.buffer) == 0 {
			h.start = sequence
		}
		h.buffer = append(h.buffer, input[:take]...)
		input = input[take:]
		offset += take
		sequence = sequence.Add(take)
		if len(h.buffer) < target || target == 5 && len(h.buffer) == 5 && binary.BigEndian.Uint16(h.buffer[3:5]) != 0 {
			continue
		}
		_, disposition := NextRecord(h.buffer, s.owner.cfg.MaxApplicationBytes)
		if disposition == StreamInvalid {
			s.fail("invalid")
			return
		}
		c := packetContext{ci: sg.CaptureInfo(offset - 1)}
		c.ci.AncillaryData = nil
		if disposition == StreamOpaque {
			result := h.framer.Feed(h.buffer, packetRecordRange{h.start, len(h.buffer)}, c, StreamHooks[packetContext]{MaxBytes: s.owner.cfg.MaxApplicationBytes, Budget: s.owner.quota})
			if result == StreamInvalid {
				s.fail("invalid")
				return
			}
			s.owner.markOpaque(s, direction, h.start, len(h.buffer))
		} else {
			pending := s.halves[0].framer.PendingBytes() + s.halves[1].framer.PendingBytes()
			if h != &s.halves[0] {
				pending += len(s.halves[0].buffer)
			} else {
				pending += len(s.halves[1].buffer)
			}
			if len(h.buffer) > s.owner.cfg.MaxApplicationBytes-pending {
				s.fail("retention_limit")
				return
			}
			hooks := StreamHooks[packetContext]{MaxBytes: s.owner.cfg.MaxApplicationBytes, Budget: s.owner.quota, Merge: func(a, b packetContext) packetContext { return b }, ContextBytes: func(packetContext) (uint64, bool) { return uint64(unsafe.Sizeof(packetContext{})), true }, Emit: func(m StreamMessage[packetContext]) bool { return s.owner.queueMessage(s, direction, m) }}
			result := h.framer.Feed(h.buffer, packetRecordRange{h.start, len(h.buffer)}, c, hooks)
			if result == StreamInvalid {
				s.fail("invalid")
				return
			}
			if result == StreamRejected {
				reason := s.reason
				if reason == "" {
					reason = "retention_limit"
				}
				s.fail(reason)
				return
			}
		}
		h.buffer = h.buffer[:0]
	}
}
func (q *packetQuota) ReserveTLS(n uint64, _ string) bool { return q.reserve(n) }
func (q *packetQuota) ReleaseTLS(n uint64)                { q.release(n) }
func (q *packetQuota) RejectTLS(string) bool              { return false }
func (s *packetStream) grow(h *packetHalf, capacity int) bool {
	if capacity > s.owner.cfg.MaxApplicationBytes || !s.owner.reserve(uint64(capacity)) {
		s.fail("retention_limit")
		return false
	}
	next := make([]byte, len(h.buffer), capacity)
	copy(next, h.buffer)
	old := h.capacity
	h.buffer = next
	h.capacity = uint64(capacity)
	s.owner.release(old)
	return true
}
func (s *packetStream) clear() {
	for i := range s.halves {
		h := &s.halves[i]
		h.buffer = nil
		s.owner.release(h.capacity)
		h.capacity = 0
		h.framer.Close(s.owner.quota)
	}
}
func (s *packetStream) fail(reason string) {
	if s.failed || s.nativeDone {
		return
	}
	s.failed = true
	s.terminal = true
	s.reason = reason
	for o := s.originals; o != nil; o = o.streamNext {
		o.terminal = true
		o.failed = true
		o.pending = false
	}
	s.clear()
}
func (s *packetStream) ReassemblyDiscontinuity(reassembly.Discontinuity) { s.fail("integrity") }
func (s *packetStream) CompareRetainedOverlap(direction reassembly.TCPFlowDirection, sequence reassembly.Sequence, incoming []byte) int {
	if different := s.owner.compareOriginals(s, direction, sequence, incoming); different != 0 {
		return different
	}
	h := &s.halves[packetDirection(direction)]
	return h.framer.CompareRetainedOverlap(sequence, incoming) + streamCompare(h.buffer, []StreamRange{{0, len(h.buffer), h.start}}, sequence, incoming)
}
func (s *packetStream) ReassemblyComplete(reassembly.AssemblerContext) bool {
	if s.nativeDone {
		return true
	}
	s.nativeDone = true
	s.terminal = true
	for o := s.originals; o != nil; o = o.streamNext {
		o.terminal = true
		if o.pending || o.covered < o.payload {
			o.failed = true
		}
		o.pending = false
	}
	s.clear()
	s.owner.active--
	return true
}
func (p *PacketProcessor) ReservePages(count int, ac reassembly.AssemblerContext) bool {
	size := reassembly.PageRetentionBytes(count)
	if size < 0 || count < 0 {
		return false
	}
	per := uint64(0)
	if c, ok := ac.(packetContext); ok {
		per = uint64(unsafe.Sizeof(c)) + uint64(len(c.namespace)+c.scope.RetainedTextBytes()+c.prefix.RetainedTextBytes())
	}
	if count > 0 && per > (math.MaxUint64-uint64(size))/uint64(count) {
		return false
	}
	return p.reserve(uint64(size) + uint64(count)*per)
}
func (p *PacketProcessor) ReleasePages(count int, ac reassembly.AssemblerContext) {
	size := reassembly.PageRetentionBytes(count)
	if size < 0 {
		panic("invalid TLS page release")
	}
	per := uint64(0)
	if c, ok := ac.(packetContext); ok {
		per = uint64(unsafe.Sizeof(c)) + uint64(len(c.namespace)+c.scope.RetainedTextBytes()+c.prefix.RetainedTextBytes())
	}
	p.release(uint64(size) + uint64(count)*per)
}
func (p *PacketProcessor) fenceInput(info capture.PacketInfo) {
	c, ok := p.context(info)
	if !ok || info.Packet.NetworkLayer() == nil {
		return
	}
	defer p.release(c.workspace)
	tcp, ok := info.Packet.TransportLayer().(*layers.TCP)
	if !ok {
		return
	}
	for s := p.streams; s != nil; s = s.next {
		if s.namespace == c.namespace && ((s.netFlow == info.Packet.NetworkLayer().NetworkFlow() && s.tcpFlow == tcp.TransportFlow()) || (s.netFlow.Reverse() == info.Packet.NetworkLayer().NetworkFlow() && s.tcpFlow.Reverse() == tcp.TransportFlow())) {
			s.fail("retention_limit")
		}
	}
}
