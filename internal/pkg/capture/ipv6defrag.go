package capture

import (
	"bytes"
	"container/heap"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	IPv6MaximumPayloadSize     = 65535
	IPv6MaximumFragmentOffset  = 8191
	IPv6MaximumFragmentListLen = 8192
)

// IPv6DefragConfig bounds one shared pool, including all isolated scopes.
// Retained payload bytes include zero-offset extension headers. Zero selects
// an operational default; these limits do not establish performance targets.
type IPv6DefragConfig struct {
	MaxDatagrams, MaxFragments, MaxPayloadBytes, MaxFragmentsPerDatagram int
	StaleAge                                                             time.Duration
}

func defaultIPv6DefragConfig() IPv6DefragConfig {
	return IPv6DefragConfig{4096, 16384, 16 << 20, IPv6MaximumFragmentListLen, 30 * time.Second}
}

func (c IPv6DefragConfig) Resolve() (IPv6DefragConfig, error) {
	d := defaultIPv6DefragConfig()
	for _, pair := range []struct {
		value    *int
		fallback int
	}{
		{&c.MaxDatagrams, d.MaxDatagrams}, {&c.MaxFragments, d.MaxFragments},
		{&c.MaxPayloadBytes, d.MaxPayloadBytes}, {&c.MaxFragmentsPerDatagram, d.MaxFragmentsPerDatagram},
	} {
		if *pair.value < 0 {
			return c, errors.New("IPv6 reassembly limits must be non-negative")
		}
		if *pair.value == 0 {
			*pair.value = pair.fallback
		}
	}
	if c.StaleAge < 0 {
		return c, errors.New("IPv6 reassembly stale age must be non-negative")
	}
	if c.StaleAge == 0 {
		c.StaleAge = d.StaleAge
	}
	if c.MaxDatagrams > c.MaxFragments || c.MaxFragmentsPerDatagram > c.MaxFragments || c.MaxFragmentsPerDatagram > IPv6MaximumFragmentListLen || c.MaxPayloadBytes < 8 {
		return c, errors.New("inconsistent IPv6 reassembly limits")
	}
	return c, nil
}

// RetainedDatagrams includes conflict barriers. Gauges count actual retained
// copies; atomic packets never enter retained state.
type IPv6DefragSnapshot struct {
	ObservedFragments, CompletedDatagrams, AtomicDatagrams, RejectedFragments, ExpiredDatagrams uint64
	RetainedDatagrams, InFlightFragments, InFlightPayloadBytes, PoisonedDatagrams               int
	Rejections                                                                                  FragmentRejectionCounts
}

type ipv6Pool struct {
	mu     sync.Mutex
	config IPv6DefragConfig
	stats  IPv6DefragSnapshot
}

// The pool lock protects each expiry heap. Live scopes share one clock.
// Independently primed file readers advance only their own heap.
type ipv6Expiry struct {
	oldest    ipv6FlowHeap
	highWater time.Time
	clockSet  bool
	serial    uint64
}

// IPv6Defragmenter isolates datagram keys while sharing admission and
// accounting with sibling scopes.
type IPv6Defragmenter struct {
	pool    *ipv6Pool
	expiry  *ipv6Expiry
	ipFlows map[ipv6FlowKey]*ipv6FragmentList
	stats   IPv6DefragSnapshot
	closed  bool
}

func NewIPv6Defragmenter() *IPv6Defragmenter {
	return newIPv6Owner(&ipv6Pool{config: defaultIPv6DefragConfig()}, &ipv6Expiry{})
}
func NewIPv6DefragmenterWithConfig(config IPv6DefragConfig) (*IPv6Defragmenter, error) {
	resolved, err := config.Resolve()
	if err != nil {
		return nil, err
	}
	return newIPv6Owner(&ipv6Pool{config: resolved}, &ipv6Expiry{}), nil
}
func newIPv6Owner(pool *ipv6Pool, expiry *ipv6Expiry) *IPv6Defragmenter {
	return &IPv6Defragmenter{pool: pool, expiry: expiry, ipFlows: make(map[ipv6FlowKey]*ipv6FragmentList)}
}

// NewScope creates a separate key namespace on the same budget and clock.
func (d *IPv6Defragmenter) NewScope() *IPv6Defragmenter {
	return newIPv6Owner(d.pool, d.expiry)
}

// NewReaderScope shares the producer's reservations with an independent file
// cursor. Reading ahead in that cursor cannot expire another cursor's fragments.
func (d *IPv6Defragmenter) NewReaderScope() *IPv6Defragmenter {
	return newIPv6Owner(d.pool, &ipv6Expiry{})
}

func (d *IPv6Defragmenter) Snapshot() IPv6DefragSnapshot {
	d.pool.mu.Lock()
	defer d.pool.mu.Unlock()
	return d.stats
}
func (d *IPv6Defragmenter) AggregateSnapshot() IPv6DefragSnapshot {
	d.pool.mu.Lock()
	defer d.pool.mu.Unlock()
	return d.pool.stats
}

type ipv6FlowKey struct {
	namespace string
	flow      gopacket.Flow
	id        uint32
}
type ipv6Fragment struct {
	offset uint16
	data   []byte
	more   bool
}
type ipv6FragmentList struct {
	owner                      *IPv6Defragmenter
	key                        ipv6FlowKey
	pieces                     []ipv6Fragment
	first                      *layers.IPv6
	prefix                     []byte
	nextHeader                 layers.IPProtocol
	highest, current, totalLen int
	finalReceived, poisoned    bool
	lastSeen                   time.Time
	serial                     uint64
	heapIndex                  int
	originals                  pendingFragmentOriginals
	contributors               []offline.FragmentContributor // Indexed input only, in physical arrival order.
}
type ipv6FlowHeap []*ipv6FragmentList

func (h ipv6FlowHeap) Len() int { return len(h) }
func (h ipv6FlowHeap) Less(i, j int) bool {
	if h[i].lastSeen.Equal(h[j].lastSeen) {
		return h[i].serial < h[j].serial
	}
	return h[i].lastSeen.Before(h[j].lastSeen)
}
func (h ipv6FlowHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i]; h[i].heapIndex = i; h[j].heapIndex = j }
func (h *ipv6FlowHeap) Push(v any) {
	f := v.(*ipv6FragmentList)
	f.heapIndex = len(*h)
	*h = append(*h, f)
}
func (h *ipv6FlowHeap) Pop() any {
	old := *h
	f := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	f.heapIndex = -1
	return f
}

func (d *IPv6Defragmenter) DefragIPv6(ip *layers.IPv6, frag *layers.IPv6Fragment) (*layers.IPv6, error) {
	return d.DefragIPv6WithTimestamp(ip, frag, time.Now())
}
func (d *IPv6Defragmenter) DefragIPv6WithTimestamp(ip *layers.IPv6, frag *layers.IPv6Fragment, t time.Time) (*layers.IPv6, error) {
	return d.DefragIPv6ScopedWithTimestamp(ip, frag, t, "")
}

// DefragIPv6ScopedWithTimestamp isolates fragment identities within the owner's
// admission pool and expiry clock. Empty namespace preserves legacy keys.
func (d *IPv6Defragmenter) DefragIPv6ScopedWithTimestamp(ip *layers.IPv6, frag *layers.IPv6Fragment, t time.Time, namespace string) (*layers.IPv6, error) {
	return d.defragIPv6(ip, frag, t, namespace, nil)
}

func (d *IPv6Defragmenter) defragIPv6(ip *layers.IPv6, frag *layers.IPv6Fragment, t time.Time, namespace string, observation *fragmentObservation) (*layers.IPv6, error) {
	p := d.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if d.closed {
		return nil, errors.New("defrag6: scope is closed")
	}
	d.advanceLocked(t)
	d.stats.ObservedFragments++
	p.stats.ObservedFragments++
	reject := func(reason fragmentRejectionReason, err error) (*layers.IPv6, error) {
		recordFragmentRejection(&d.stats.RejectedFragments, &d.stats.Rejections, reason)
		recordFragmentRejection(&p.stats.RejectedFragments, &p.stats.Rejections, reason)
		return nil, err
	}
	if ip == nil || frag == nil {
		return reject(fragmentMalformed, errors.New("defrag6: nil IPv6 or fragment layer"))
	}
	atomic := frag.FragmentOffset == 0 && !frag.MoreFragments
	keyed := ip.SrcIP.To16() != nil && ip.DstIP.To16() != nil
	var key ipv6FlowKey
	if keyed {
		key = ipv6FlowKey{namespace: namespace, flow: gopacket.NewFlow(layers.EndpointIPv6, ip.SrcIP.To16(), ip.DstIP.To16()), id: frag.Identification}
	}
	fl := d.ipFlows[key]
	invalidate := func(reason fragmentRejectionReason, err error) (*layers.IPv6, error) {
		// Atomic fragments are independent even when an ID collides (RFC 6946).
		if keyed && !atomic && fl != nil {
			p.poisonLocked(fl)
		}
		return reject(reason, err)
	}
	payload, prefix, next, err := ipv6FragmentView(ip, frag)
	if err != nil {
		return invalidate(fragmentMalformed, err)
	}
	start := int(frag.FragmentOffset) * 8
	if frag.FragmentOffset > IPv6MaximumFragmentOffset || len(payload) > IPv6MaximumPayloadSize-start {
		return invalidate(fragmentMalformed, errors.New("defrag6: fragment would exceed maximum IPv6 payload size or offset"))
	}
	if !atomic && (len(payload) == 0 || (frag.MoreFragments && len(payload)%8 != 0)) {
		return invalidate(fragmentMalformed, errors.New("defrag6: empty or non-aligned IPv6 fragment payload"))
	}
	if atomic {
		var funded bool
		observation, funded = observation.reserveFor(nil, 0)
		if !funded {
			return reject(fragmentPayloadLimit, errors.New("defrag6: physical fragment backing capacity exhausted"))
		}
		var originals pendingFragmentOriginals
		originals.append(observation)
		defer originals.release()
		out := ipv6HeaderCopy(ip)
		out.NextHeader = next
		out.Payload = append(append([]byte(nil), prefix...), payload...)
		out.Length = uint16(len(out.Payload))
		if observation != nil {
			var records []offline.FragmentContributor
			if err := observation.admit(&records, &originals, 1, true); err != nil {
				return reject(fragmentMalformed, err)
			}
		}
		d.stats.AtomicDatagrams++
		p.stats.AtomicDatagrams++
		return out, nil
	}
	if fl != nil && fl.poisoned {
		return reject(fragmentInvalidated, errors.New("defrag6: datagram invalidated until expiry"))
	}
	end := start + len(payload)
	final := !frag.MoreFragments
	if fl != nil {
		if fl.finalReceived && (end > fl.totalLen || (!final && end >= fl.totalLen) || (final && end != fl.totalLen)) {
			return invalidate(fragmentTerminalConflict, errors.New("defrag6: conflicting final bounds"))
		}
		duplicate := false
		for _, piece := range fl.pieces {
			otherStart, otherEnd := int(piece.offset), int(piece.offset)+len(piece.data)
			if final && (otherEnd > end || (piece.more && otherEnd >= end)) {
				return invalidate(fragmentTerminalConflict, errors.New("defrag6: conflicting final bounds"))
			}
			if start == otherStart && end == otherEnd && frag.MoreFragments == piece.more && bytes.Equal(payload, piece.data) {
				duplicate = true
			} else if max(start, otherStart) < min(end, otherEnd) {
				return invalidate(fragmentOverlapConflict, errors.New("defrag6: overlapping IPv6 fragments"))
			}
		}
		if start == 0 && fl.first != nil && (next != fl.first.NextHeader || !bytes.Equal(prefix, fl.prefix) || frag.NextHeader != fl.nextHeader) {
			return invalidate(fragmentHeaderConflict, errors.New("defrag6: conflicting first-fragment headers"))
		}
		if duplicate {
			return nil, nil
		}
	}
	prefixSize := 0
	if fl != nil {
		prefixSize = len(fl.prefix)
	}
	if start == 0 {
		prefixSize = len(prefix)
	}
	highest := end
	if fl != nil {
		highest = max(highest, fl.highest)
	}
	if prefixSize > IPv6MaximumPayloadSize-highest {
		return invalidate(fragmentMalformed, errors.New("defrag6: reassembled IPv6 payload exceeds maximum length"))
	}
	addBytes := len(payload)
	if start == 0 && (fl == nil || fl.first == nil) {
		addBytes += len(prefix)
	}
	if fl == nil && p.stats.RetainedDatagrams >= p.config.MaxDatagrams {
		return reject(fragmentDatagramLimit, errors.New("defrag6: reassembly capacity exhausted"))
	}
	if p.stats.InFlightFragments >= p.config.MaxFragments {
		return reject(fragmentFragmentLimit, errors.New("defrag6: reassembly capacity exhausted"))
	}
	if addBytes > p.config.MaxPayloadBytes-p.stats.InFlightPayloadBytes {
		return reject(fragmentPayloadLimit, errors.New("defrag6: reassembly capacity exhausted"))
	}
	if fl != nil && len(fl.pieces) >= p.config.MaxFragmentsPerDatagram {
		return reject(fragmentDatagramFragmentLimit, errors.New("defrag6: reassembly capacity exhausted"))
	}
	var previous *pendingFragmentOriginals
	var pieces int
	if fl != nil {
		previous, pieces = &fl.originals, len(fl.pieces)
	}
	var funded bool
	observation, funded = observation.reserveFor(previous, pieces)
	if !funded {
		return reject(fragmentPayloadLimit, errors.New("defrag6: physical fragment backing capacity exhausted"))
	}
	if fl == nil {
		key.namespace = strings.Clone(namespace)
		d.expiry.serial++
		fl = &ipv6FragmentList{owner: d, key: key, totalLen: -1, lastSeen: d.expiry.highWater, serial: d.expiry.serial}
		d.ipFlows[key] = fl
		heap.Push(&d.expiry.oldest, fl)
		d.stats.RetainedDatagrams++
		p.stats.RetainedDatagrams++
	}
	if start == 0 && fl.first == nil {
		fl.first = ipv6HeaderCopy(ip)
		fl.first.NextHeader = next
		fl.prefix = copyIPv6Bytes(prefix)
		fl.nextHeader = frag.NextHeader
	}
	fl.originals.append(observation)
	if observation.physical() {
		// ipv6FragmentView validated this exact range against the declared IP length.
		payload = frag.Payload[:len(payload):len(payload)]
	} else {
		payload = copyIPv6Bytes(payload)
	}
	fl.pieces = append(fl.pieces, ipv6Fragment{uint16(start), payload, frag.MoreFragments})
	fl.current += len(payload)
	fl.highest = max(fl.highest, end)
	if final {
		fl.finalReceived = true
		fl.totalLen = end
	}
	d.stats.InFlightFragments++
	p.stats.InFlightFragments++
	d.stats.InFlightPayloadBytes += addBytes
	p.stats.InFlightPayloadBytes += addBytes
	if d.expiry.highWater.After(fl.lastSeen) {
		fl.lastSeen = d.expiry.highWater
		heap.Fix(&d.expiry.oldest, fl.heapIndex)
	}
	complete := fl.finalReceived && fl.current == fl.totalLen && fl.first != nil
	if err := observation.admit(&fl.contributors, &fl.originals, len(fl.pieces), complete); err != nil {
		return invalidate(fragmentMalformed, err)
	}
	if !complete {
		return nil, nil
	}
	sort.Slice(fl.pieces, func(i, j int) bool { return fl.pieces[i].offset < fl.pieces[j].offset })
	out := ipv6HeaderCopy(fl.first)
	out.Payload = make([]byte, 0, len(fl.prefix)+fl.totalLen)
	out.Payload = append(out.Payload, fl.prefix...)
	for _, piece := range fl.pieces {
		out.Payload = append(out.Payload, piece.data...)
	}
	out.Length = uint16(len(out.Payload))
	d.stats.CompletedDatagrams++
	p.stats.CompletedDatagrams++
	p.removeLocked(fl)
	return out, nil
}
func ipv6HeaderCopy(ip *layers.IPv6) *layers.IPv6 {
	return &layers.IPv6{Version: ip.Version, TrafficClass: ip.TrafficClass, FlowLabel: ip.FlowLabel, NextHeader: ip.NextHeader, HopLimit: ip.HopLimit, SrcIP: append([]byte(nil), ip.SrcIP.To16()...), DstIP: append([]byte(nil), ip.DstIP.To16()...)}
}

func copyIPv6Bytes(data []byte) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	return out
}

// Close releases and fences this scope, without closing its sibling scopes.
func (d *IPv6Defragmenter) Close() {
	d.pool.mu.Lock()
	defer d.pool.mu.Unlock()
	if d.closed {
		return
	}
	d.closed = true
	for _, fl := range d.ipFlows {
		d.pool.removeLocked(fl)
	}
}
func (p *ipv6Pool) releasePayloadLocked(fl *ipv6FragmentList) {
	fragments, n := len(fl.pieces), fl.current+len(fl.prefix)
	fl.owner.stats.InFlightFragments -= fragments
	p.stats.InFlightFragments -= fragments
	fl.owner.stats.InFlightPayloadBytes -= n
	p.stats.InFlightPayloadBytes -= n
	fl.pieces = nil
	fl.contributors = nil
	fl.originals.release()
	fl.prefix = nil
	fl.first = nil
	fl.current = 0
}
func (p *ipv6Pool) poisonLocked(fl *ipv6FragmentList) {
	if fl.poisoned {
		return
	}
	p.releasePayloadLocked(fl)
	fl.poisoned = true
	fl.owner.stats.PoisonedDatagrams++
	p.stats.PoisonedDatagrams++
}
func (p *ipv6Pool) removeLocked(fl *ipv6FragmentList) {
	delete(fl.owner.ipFlows, fl.key)
	heap.Remove(&fl.owner.expiry.oldest, fl.heapIndex)
	p.releasePayloadLocked(fl)
	fl.owner.stats.RetainedDatagrams--
	p.stats.RetainedDatagrams--
	if fl.poisoned {
		fl.owner.stats.PoisonedDatagrams--
		p.stats.PoisonedDatagrams--
	}
}
func (d *IPv6Defragmenter) discardLocked(cutoff time.Time) int {
	n := 0
	for len(d.expiry.oldest) > 0 && !d.expiry.oldest[0].lastSeen.After(cutoff) {
		fl := d.expiry.oldest[0]
		fl.owner.stats.ExpiredDatagrams++
		d.pool.stats.ExpiredDatagrams++
		d.pool.removeLocked(fl)
		n++
	}
	return n
}
func (d *IPv6Defragmenter) advanceLocked(t time.Time) {
	if !d.expiry.clockSet || t.After(d.expiry.highWater) {
		d.expiry.highWater = t
		d.expiry.clockSet = true
	}
	d.discardLocked(d.expiry.highWater.Add(-d.pool.config.StaleAge))
}

// AdvanceTime expires fragments in all scopes that share this clock.
func (d *IPv6Defragmenter) AdvanceTime(t time.Time) {
	d.pool.mu.Lock()
	defer d.pool.mu.Unlock()
	if d.closed {
		return
	}
	d.advanceLocked(t)
}
func (d *IPv6Defragmenter) DiscardOlderThan(t time.Time) int {
	d.pool.mu.Lock()
	defer d.pool.mu.Unlock()
	if d.closed {
		return 0
	}
	return d.discardLocked(t)
}
func (d *IPv6Defragmenter) inFlight() int { return d.Snapshot().RetainedDatagrams }

// ipv6FragmentView checks the current outer extension chain and removes only
// its Fragment header. Layer-only callers supply a direct fragment.
func ipv6FragmentView(ip *layers.IPv6, frag *layers.IPv6Fragment) (payload, prefix []byte, next layers.IPProtocol, err error) {
	bad := func() (a, b []byte, c layers.IPProtocol, e error) {
		return nil, nil, 0, errors.New("defrag6: invalid or truncated IPv6 fragment framing")
	}
	if ip.Version != 6 || ip.SrcIP.To16() == nil || ip.DstIP.To16() == nil || ip.FlowLabel > 0xfffff {
		return bad()
	}
	if len(ip.Contents) == 0 && len(ip.Payload) == 0 && ip.HopByHop == nil {
		if len(frag.Payload) > IPv6MaximumPayloadSize-8 {
			return bad()
		}
		return frag.Payload, nil, frag.NextHeader, nil
	}
	if len(ip.Contents) != 40 || ip.Length == 0 {
		return bad()
	}
	var hbh []byte
	if ip.HopByHop != nil {
		hbh = ip.HopByHop.LayerContents()
	}
	if len(hbh) > int(ip.Length) || len(ip.Payload) < int(ip.Length)-len(hbh) {
		return bad()
	}
	raw := make([]byte, int(ip.Length))
	copy(raw, hbh)
	copy(raw[len(hbh):], ip.Payload)
	protocol := ip.NextHeader
	offset, previous := 0, -1
	for protocol != layers.IPProtocolIPv6Fragment {
		if offset > len(raw)-2 {
			return bad()
		}
		n := 0
		switch protocol {
		case layers.IPProtocolIPv6HopByHop, layers.IPProtocolIPv6Routing, layers.IPProtocolIPv6Destination:
			n = (int(raw[offset+1]) + 1) * 8
		case layers.IPProtocolAH:
			n = (int(raw[offset+1]) + 2) * 4
			if n < 12 {
				return bad()
			}
		default:
			return bad()
		}
		if n < 8 || n > len(raw)-offset {
			return bad()
		}
		protocol = layers.IPProtocol(raw[offset])
		previous = offset
		offset += n
	}
	if offset > len(raw)-8 || len(frag.Contents) != 8 || !bytes.Equal(raw[offset:offset+8], frag.Contents) {
		return bad()
	}
	payload = raw[offset+8:]
	if len(frag.Payload) < len(payload) || !bytes.Equal(payload, frag.Payload[:len(payload)]) {
		return bad()
	}
	prefix = raw[:offset]
	if previous >= 0 {
		prefix[previous] = byte(frag.NextHeader)
		next = ip.NextHeader
	} else {
		next = frag.NextHeader
	}
	return payload, prefix, next, nil
}
