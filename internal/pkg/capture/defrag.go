// Package capture provides network packet capture functionality.
// This file contains a custom IPv4 defragmenter based on gopacket's ip4defrag
// with RFC 791-compliant handling of small final fragments.
//
// gopacket's ip4defrag incorrectly rejects final fragments smaller than 8 bytes.
// Per RFC 791, only intermediate fragments (MF=1) must be multiples of 8 bytes.
// Final fragments (MF=0, offset > 0) can be any size, including 1-7 bytes.
//
// This is critical for VoIP because large SIP INVITEs can fragment such that
// the final fragment (containing the tail end of SDP with media ports) is
// smaller than 8 bytes. Without this fix, those fragments are rejected and
// RTP correlation fails, creating "RTP-only" calls.
package capture

import (
	"bytes"
	"container/heap"
	"container/list"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Fragment size and offset constants per RFC 791
const (
	// IPv4MinimumFragmentSize is the minimum size for non-final fragments.
	// Per RFC 791, fragment offset is in 8-octet units, so intermediate
	// fragments must be multiples of 8 bytes. Final fragments can be any size.
	IPv4MinimumFragmentSize = 8

	// IPv4MaximumSize is the maximum size of an IPv4 packet (2^16 - 1)
	IPv4MaximumSize = 65535

	// IPv4MaximumFragmentOffset is the maximum fragment offset value
	// (13 bits = 8191, in 8-byte units = 65528 bytes)
	IPv4MaximumFragmentOffset = 8191

	// IPv4MaximumFragmentListLen limits fragments per flow to prevent DoS
	IPv4MaximumFragmentListLen = 8192
)

// IPv4DefragConfig bounds incomplete datagrams across one producer’s IPv4 scopes.
// Zero values select defaults; negative values are invalid.
type IPv4DefragConfig struct {
	MaxDatagrams            int
	MaxFragments            int
	MaxPayloadBytes         int
	MaxFragmentsPerDatagram int
	StaleAge                time.Duration
	SweepInterval           time.Duration
}

func (c IPv4DefragConfig) Resolve() (IPv4DefragConfig, error) {
	if c.MaxDatagrams < 0 || c.MaxFragments < 0 || c.MaxPayloadBytes < 0 || c.MaxFragmentsPerDatagram < 0 || c.StaleAge < 0 || c.SweepInterval < 0 {
		return c, errors.New("IPv4 defragmentation limits must be non-negative")
	}
	if c.MaxDatagrams == 0 {
		c.MaxDatagrams = 4096
	}
	if c.MaxFragments == 0 {
		c.MaxFragments = 16384
	}
	if c.MaxPayloadBytes == 0 {
		c.MaxPayloadBytes = 16 << 20
	}
	if c.MaxFragmentsPerDatagram == 0 {
		c.MaxFragmentsPerDatagram = 128
	}
	if c.StaleAge == 0 {
		c.StaleAge = 30 * time.Second
	}
	if c.SweepInterval == 0 {
		c.SweepInterval = 5 * time.Second
	}
	if c.MaxFragmentsPerDatagram > IPv4MaximumFragmentListLen || c.MaxFragmentsPerDatagram > c.MaxFragments || c.MaxDatagrams > c.MaxFragments || c.MaxPayloadBytes < IPv4MinimumFragmentSize {
		return c, errors.New("inconsistent IPv4 defragmentation limits")
	}
	return c, nil
}

// IPv4DefragSnapshot is cumulative for one defragmenter, except InFlight fields.
// Rejected counts invalid fragments and incoming fragments that cannot fit.
type IPv4DefragSnapshot struct {
	ObservedFragments    uint64
	CompletedDatagrams   uint64
	RejectedFragments    uint64
	Rejections           FragmentRejectionCounts
	ExpiredDatagrams     uint64
	CapacityEvictions    uint64
	InFlightDatagrams    int
	InFlightFragments    int
	InFlightPayloadBytes int
}

// ipv4Pool owns the producer-wide reservations and protects every scope and
// expiry heap that charges this pool.
type ipv4Pool struct {
	mu     sync.Mutex
	config IPv4DefragConfig
	total  IPv4DefragSnapshot
}

type ipv4Expiry struct {
	oldest     flowHeap
	nextSerial uint64
	highWater  time.Time
	clockSet   bool
}

// IPv4Defragmenter owns the flows in one scope. Siblings share a capacity
// limit even when their namespace, protocol, addresses and fragment ID match.
type IPv4Defragmenter struct {
	*ipv4Pool
	*ipv4Expiry
	ipFlows map[ipv4FlowKey]*fragmentList
	stats   IPv4DefragSnapshot
	closed  bool
}

// NewIPv4Defragmenter creates a new defragmenter with an initialized flow map.
func NewIPv4Defragmenter() *IPv4Defragmenter {
	d, _ := NewIPv4DefragmenterWithConfig(IPv4DefragConfig{})
	return d
}

func NewIPv4DefragmenterWithConfig(config IPv4DefragConfig) (*IPv4Defragmenter, error) {
	resolved, err := config.Resolve()
	if err != nil {
		return nil, err
	}
	pool := &ipv4Pool{config: resolved}
	return newIPv4Scope(pool, &ipv4Expiry{}), nil
}

func newIPv4Scope(pool *ipv4Pool, expiry *ipv4Expiry) *IPv4Defragmenter {
	return &IPv4Defragmenter{ipv4Pool: pool, ipv4Expiry: expiry, ipFlows: make(map[ipv4FlowKey]*fragmentList)}
}

// NewScope isolates datagram identities within the same producer allowance.
func (d *IPv4Defragmenter) NewScope() *IPv4Defragmenter {
	return newIPv4Scope(d.ipv4Pool, d.ipv4Expiry)
}

// NewReaderScope gives a file cursor its own expiry heap. Priming another
// cursor for a timestamp merge must not expire fragments before this cursor
// has read their successors. All cursors still charge the same producer pool.
func (d *IPv4Defragmenter) NewReaderScope() *IPv4Defragmenter {
	return newIPv4Scope(d.ipv4Pool, &ipv4Expiry{})
}

func (d *IPv4Defragmenter) Snapshot() IPv4DefragSnapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stats
}

// AggregateSnapshot includes cumulative outcomes from retired scopes. In-flight
// values count only resources still held by the pool.
func (d *IPv4Defragmenter) AggregateSnapshot() IPv4DefragSnapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.total
}

func (d *IPv4Defragmenter) rejectLocked(reason fragmentRejectionReason) {
	recordFragmentRejection(&d.stats.RejectedFragments, &d.stats.Rejections, reason)
	recordFragmentRejection(&d.total.RejectedFragments, &d.total.Rejections, reason)
}

// ipv4FlowKey uniquely identifies a fragmented packet flow
type ipv4FlowKey struct {
	namespace string        // Caller-owned observation domain; empty preserves legacy behavior.
	flow      gopacket.Flow // src/dst IP pair
	id        uint16        // IP identification field
	protocol  layers.IPProtocol
}

// fragmentList holds fragments for a single IP packet being reassembled
type fragmentList struct {
	owner         *IPv4Defragmenter
	List          list.List // Ordered list of fragments
	Highest       uint16    // Highest byte offset seen (offset + length)
	FinalReceived bool      // True when last fragment (MF=0) received
	LastSeen      time.Time // For cleanup of stale fragments
	key           ipv4FlowKey
	heapIndex     int
	payloadBytes  int
	finalEnd      uint16
	serial        uint64
	originals     pendingFragmentOriginals
	contributors  []offline.FragmentContributor // Indexed input only, in physical arrival order.
}

type flowHeap []*fragmentList

func (h flowHeap) Len() int { return len(h) }
func (h flowHeap) Less(i, j int) bool {
	if h[i].LastSeen.Equal(h[j].LastSeen) {
		return h[i].serial < h[j].serial
	}
	return h[i].LastSeen.Before(h[j].LastSeen)
}
func (h flowHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i]; h[i].heapIndex = i; h[j].heapIndex = j }
func (h *flowHeap) Push(x any)   { fl := x.(*fragmentList); fl.heapIndex = len(*h); *h = append(*h, fl) }
func (h *flowHeap) Pop() any {
	old := *h
	fl := old[len(old)-1]
	old[len(old)-1] = nil // Removed payloads must not remain owned by heap capacity.
	*h = old[:len(old)-1]
	fl.heapIndex = -1
	return fl
}

// removeLocked removes only the flow instance that was inspected.
func (d *IPv4Defragmenter) removeLocked(fl *fragmentList) bool {
	if d.ipFlows[fl.key] != fl {
		return false
	}
	delete(d.ipFlows, fl.key)
	heap.Remove(&d.oldest, fl.heapIndex)
	d.stats.InFlightDatagrams--
	d.total.InFlightDatagrams--
	d.total.InFlightFragments -= fl.List.Len()
	d.total.InFlightPayloadBytes -= fl.payloadBytes
	d.stats.InFlightFragments -= fl.List.Len()
	d.stats.InFlightPayloadBytes -= fl.payloadBytes
	fl.contributors = nil
	fl.originals.release()
	return true
}

// DefragIPv4 attempts to reassemble an IPv4 fragment.
//
// Returns:
//   - (*layers.IPv4, nil) - Reassembled packet when all fragments received
//   - (in, nil) - Original packet if not fragmented
//   - (nil, nil) - Fragment stored, waiting for more fragments
//   - (nil, error) - Fragment rejected due to security checks
func (d *IPv4Defragmenter) DefragIPv4(in *layers.IPv4) (*layers.IPv4, error) {
	return d.DefragIPv4WithTimestamp(in, time.Now())
}

// DefragIPv4WithTimestamp is like DefragIPv4 but uses the provided timestamp
// instead of time.Now(). Useful for processing PCAP files where packet
// timestamps should be used for fragment timeout decisions. Expiry uses the
// greatest timestamp seen by this reassembler, including AdvanceTime calls.
func (d *IPv4Defragmenter) DefragIPv4WithTimestamp(in *layers.IPv4, t time.Time) (*layers.IPv4, error) {
	return d.DefragIPv4ScopedWithTimestamp(in, t, "")
}

// DefragIPv4ScopedWithTimestamp separates identical network tuples from distinct
// observation domains while sharing one clock, configuration and capacity pool.
// A namespace is immutable identity, not an independent resource allowance.
func (d *IPv4Defragmenter) DefragIPv4ScopedWithTimestamp(in *layers.IPv4, t time.Time, namespace string) (*layers.IPv4, error) {
	return d.defragIPv4(in, t, namespace, nil)
}

func (d *IPv4Defragmenter) defragIPv4(in *layers.IPv4, t time.Time, namespace string, observation *fragmentObservation) (*layers.IPv4, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, errors.New("defrag: IPv4 scope closed")
	}
	d.advanceTimeLocked(t)
	fragmented := in != nil && isIPv4Fragment(in)
	if fragmented {
		d.stats.ObservedFragments++
		d.total.ObservedFragments++
	}
	// A malformed address cannot identify an existing IPv4 datagram. Other
	// invalid fields must not leave previously retained bytes eligible to finish.
	var key ipv4FlowKey
	keyed := in != nil && in.SrcIP.To4() != nil && in.DstIP.To4() != nil
	if keyed {
		key = ipv4FlowKey{namespace: namespace, flow: gopacket.NewFlow(layers.EndpointIPv4, in.SrcIP.To4(), in.DstIP.To4()), id: in.Id, protocol: in.Protocol}
	}
	if err := validateIPv4Fragment(in); err != nil {
		if fragmented {
			d.rejectLocked(fragmentMalformed)
		}
		if fl := d.ipFlows[key]; keyed && fl != nil {
			d.removeLocked(fl)
		}
		return nil, err
	}
	if !fragmented {
		// A whole datagram supersedes incomplete fragments with the same ID.
		if fl := d.ipFlows[key]; fl != nil {
			d.removeLocked(fl)
		}
		return in, nil
	}

	fl, exists := d.ipFlows[key]
	if exists {
		duplicate, err := fl.validate(in)
		if err != nil {
			d.rejectLocked(fragmentReason(err))
			d.removeLocked(fl)
			return nil, err
		}
		if duplicate {
			// Retransmissions do not consume capacity or refresh idle retention.
			return nil, nil
		}
	}
	fragBytes := len(in.Payload)
	if fragBytes > d.config.MaxPayloadBytes {
		d.rejectLocked(fragmentPayloadLimit)
		return nil, fmt.Errorf("defrag: fragment exceeds retained payload limit (%d)", d.config.MaxPayloadBytes)
	}
	if exists && fl.List.Len() >= d.config.MaxFragmentsPerDatagram {
		d.rejectLocked(fragmentDatagramFragmentLimit)
		return nil, fmt.Errorf("defrag: fragment list exceeded maximum size (%d)", d.config.MaxFragmentsPerDatagram)
	}
	if exists && fl.List.Len() >= d.config.MaxFragments {
		d.rejectLocked(fragmentFragmentLimit)
		return nil, errors.New("defrag: protected datagram exceeds capacity")
	}
	if exists && fragBytes > d.config.MaxPayloadBytes-fl.payloadBytes {
		d.rejectLocked(fragmentPayloadLimit)
		return nil, errors.New("defrag: protected datagram exceeds capacity")
	}
	// Admission pressure cannot discard another admitted datagram. Subtraction
	// checks also avoid overflow with large explicitly configured byte limits.
	if !exists && d.total.InFlightDatagrams >= d.config.MaxDatagrams {
		d.rejectLocked(fragmentDatagramLimit)
		return nil, errors.New("defrag: capacity exhausted")
	}
	if d.total.InFlightFragments >= d.config.MaxFragments {
		d.rejectLocked(fragmentFragmentLimit)
		return nil, errors.New("defrag: capacity exhausted")
	}
	if fragBytes > d.config.MaxPayloadBytes-d.total.InFlightPayloadBytes {
		d.rejectLocked(fragmentPayloadLimit)
		return nil, errors.New("defrag: capacity exhausted")
	}
	var previous *pendingFragmentOriginals
	var pieces int
	if exists {
		previous, pieces = &fl.originals, fl.List.Len()
	}
	var funded bool
	observation, funded = observation.reserveFor(previous, pieces)
	if !funded {
		d.rejectLocked(fragmentPayloadLimit)
		return nil, errors.New("defrag: physical fragment backing capacity exhausted")
	}
	if !exists {
		key.namespace = strings.Clone(namespace)
		d.nextSerial++
		fl = &fragmentList{owner: d, key: key, LastSeen: d.highWater, serial: d.nextSerial}
		d.ipFlows[key] = fl
		d.stats.InFlightDatagrams++
		d.total.InFlightDatagrams++
		heap.Push(&d.oldest, fl)
	}
	d.total.InFlightFragments++
	d.total.InFlightPayloadBytes += fragBytes
	d.stats.InFlightFragments++
	d.stats.InFlightPayloadBytes += fragBytes
	fl.payloadBytes += fragBytes
	fl.originals.append(observation)
	fragment := in
	if !observation.physical() {
		fragment = cloneIPv4Fragment(in)
	}
	out, err := fl.insert(fragment)
	if err != nil {
		d.rejectLocked(fragmentMalformed)
		d.removeLocked(fl)
		return nil, err
	}
	if err := observation.admit(&fl.contributors, &fl.originals, fl.List.Len(), out != nil); err != nil {
		d.rejectLocked(fragmentMalformed)
		d.removeLocked(fl)
		return nil, err
	}
	if d.highWater.After(fl.LastSeen) {
		fl.LastSeen = d.highWater
		heap.Fix(&d.oldest, fl.heapIndex)
	}
	if out != nil {
		d.stats.CompletedDatagrams++
		d.total.CompletedDatagrams++
		d.removeLocked(fl)
	}
	return out, nil
}

// AdvanceTime expires idle datagrams before the next lookup. Offline readers
// call it for every valid record, including non-IPv4 or filtered-out records.
// Backward timestamps never move the clock back or revive expired state.
func (d *IPv4Defragmenter) AdvanceTime(t time.Time) {
	d.expireAt(t)
}

// expireAt advances the shared clock even when the heap is empty. A producer
// may arrive after an idle sweep with a timestamp it sampled before the sweep.
func (d *IPv4Defragmenter) expireAt(t time.Time) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0
	}
	return d.advanceTimeLocked(t)
}

func (d *IPv4Defragmenter) advanceTimeLocked(t time.Time) int {
	if !d.clockSet || t.After(d.highWater) {
		d.highWater, d.clockSet = t, true
	}
	return d.discardThroughLocked(d.highWater.Add(-d.config.StaleAge))
}

func (d *IPv4Defragmenter) discardThroughLocked(cutoff time.Time) int {
	count := 0
	for len(d.oldest) > 0 && !d.oldest[0].LastSeen.After(cutoff) {
		fl := d.oldest[0]
		fl.owner.removeLocked(fl)
		fl.owner.stats.ExpiredDatagrams++
		d.total.ExpiredDatagrams++
		count++
	}
	return count
}

// DiscardOlderThan removes fragment lists whose latest update was at or before
// time t. Returns the number of flows discarded.
// This should be called periodically to prevent memory leaks from
// incomplete fragment sequences.
func (d *IPv4Defragmenter) DiscardOlderThan(t time.Time) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0
	}
	return d.discardThroughLocked(t)
}

// discardPending retires the current file section's retained datagrams while
// preserving the cursor's aggregate counters and high-water clock.
func (d *IPv4Defragmenter) discardPending() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.releasePendingLocked()
}

func (d *IPv4Defragmenter) releasePendingLocked() {
	for _, fragments := range d.ipFlows {
		d.removeLocked(fragments)
	}
}

// Close releases this scope's entries and fences it from subsequent admission.
func (d *IPv4Defragmenter) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	d.releasePendingLocked()
}

// DiscardNamespace retires retained fragments from one observation domain.
// Other domains, shared clock progress and cumulative expiry statistics remain
// unchanged. It returns the number of retired datagrams.
func (d *IPv4Defragmenter) DiscardNamespace(namespace string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	count := 0
	for key, fragments := range d.ipFlows {
		if key.namespace == namespace && d.removeLocked(fragments) {
			count++
		}
	}
	return count
}

func isIPv4Fragment(ip *layers.IPv4) bool {
	return ip.Flags&layers.IPv4MoreFragments != 0 || ip.FragOffset != 0
}

// validateIPv4Fragment checks one IPv4 header and its captured payload without
// allocating or changing reassembly state.
//
// RFC 791 COMPLIANCE FIX:
// gopacket's original implementation incorrectly rejects ALL fragments smaller
// than 8 bytes. Per RFC 791, only intermediate fragments (MF=1) must be
// multiples of 8 bytes because the fragment offset field is in 8-byte units.
// Final fragments (MF=0 with offset > 0) can be any size.
//
// This is critical for SIP/VoIP where large INVITEs can fragment such that
// the final piece is 1-7 bytes (e.g., "13\r\n\r\n" = 7 bytes).
func validateIPv4Fragment(ip *layers.IPv4) error {
	if ip == nil || ip.Version != 4 || ip.SrcIP.To4() == nil || ip.DstIP.To4() == nil || ip.IHL < 5 || ip.IHL > 15 || ip.Length < uint16(ip.IHL)*4 {
		return errors.New("defrag: invalid IPv4 fragment length")
	}
	if ip.Flags & ^(layers.IPv4MoreFragments|layers.IPv4DontFragment) != 0 || (isIPv4Fragment(ip) && ip.Flags&layers.IPv4DontFragment != 0) {
		return errors.New("defrag: invalid IPv4 fragment flags")
	}
	// Calculate fragment payload size (total length - IP header length)
	fragSize := ip.Length - uint16(ip.IHL)*4

	// Determine if this is the final fragment (MF=0 means no more fragments)
	isFinalFragment := ip.Flags&layers.IPv4MoreFragments == 0

	// RFC 791 compliance: only enforce 8-byte minimum for non-final fragments
	// Final fragments can be any size (1-7 bytes is valid)
	if !isFinalFragment && fragSize < IPv4MinimumFragmentSize {
		return fmt.Errorf("defrag: non-final fragment too small (%d < %d bytes)",
			fragSize, IPv4MinimumFragmentSize)
	}
	if (!isFinalFragment && fragSize%8 != 0) || (isIPv4Fragment(ip) && fragSize == 0) {
		return errors.New("defrag: invalid IPv4 fragment alignment or empty payload")
	}

	// Validate fragment offset is within bounds
	if ip.FragOffset > IPv4MaximumFragmentOffset {
		return fmt.Errorf("defrag: fragment offset too large (%d > %d)",
			ip.FragOffset, IPv4MaximumFragmentOffset)
	}

	// Convert offset to bytes (offset field is in 8-byte units)
	fragOffsetBytes := uint32(ip.FragOffset) * 8

	// Ensure reassembled packet won't exceed maximum IP size
	// Nonzero fragments need not carry all options from the first header.
	// Check the minimum header here, then the actual first header in validate.
	if fragOffsetBytes+uint32(fragSize)+20 > IPv4MaximumSize {
		return fmt.Errorf("defrag: fragment would exceed maximum IP size (%d > %d)",
			fragOffsetBytes+uint32(fragSize)+20, IPv4MaximumSize)
	}
	if int(fragSize) != len(ip.Payload) {
		return errors.New("defrag: invalid IPv4 fragment length")
	}
	if err := validateIPv4Options(ip); err != nil {
		return err
	}

	return nil
}

// validate runs before quota admission. A conflict invalidates the old datagram
// even when the conflicting fragment itself would not fit the retention budget.
func (fl *fragmentList) validate(in *layers.IPv4) (bool, error) {
	start, end := int(in.FragOffset)*8, int(in.FragOffset)*8+len(in.Payload)
	final := in.Flags&layers.IPv4MoreFragments == 0
	if fl.FinalReceived && (end > int(fl.finalEnd) || (!final && end >= int(fl.finalEnd)) || (final && end != int(fl.finalEnd))) {
		return false, fragmentRejected(fragmentTerminalConflict, errors.New("defrag: conflicting IPv4 terminal bounds"))
	}
	firstHeader := 20
	if in.FragOffset == 0 {
		firstHeader = int(in.IHL) * 4
	}
	duplicate := false
	for e := fl.List.Front(); e != nil; e = e.Next() {
		frag := e.Value.(*layers.IPv4)
		otherStart := int(frag.FragOffset) * 8
		otherEnd := otherStart + len(frag.Payload)
		if frag.FragOffset == 0 {
			firstHeader = int(frag.IHL) * 4
			if in.FragOffset == 0 && !sameIPv4Options(in, frag) {
				return false, fragmentRejected(fragmentHeaderConflict, errors.New("defrag: conflicting IPv4 first header"))
			}
		}
		if final && (otherEnd > end || (frag.Flags&layers.IPv4MoreFragments != 0 && otherEnd >= end)) {
			return false, fragmentRejected(fragmentTerminalConflict, errors.New("defrag: conflicting IPv4 terminal bounds"))
		}
		lo, hi := max(start, otherStart), min(end, otherEnd)
		if lo < hi && !bytes.Equal(in.Payload[lo-start:hi-start], frag.Payload[lo-otherStart:hi-otherStart]) {
			return false, fragmentRejected(fragmentOverlapConflict, errors.New("defrag: conflicting IPv4 fragment overlap"))
		}
		if start == otherStart && end == otherEnd && in.Flags&layers.IPv4MoreFragments == frag.Flags&layers.IPv4MoreFragments {
			duplicate = true
		}
	}
	if max(end, int(fl.Highest))+firstHeader > IPv4MaximumSize {
		return false, errors.New("defrag: reassembled packet would exceed maximum IP size")
	}
	return duplicate, nil
}

func validateIPv4Options(ip *layers.IPv4) error {
	size := 20
	for i, option := range ip.Options {
		switch option.OptionType {
		case 0, 1:
			if len(option.OptionData) != 0 || (option.OptionType == 0 && i != len(ip.Options)-1) {
				return errors.New("defrag: invalid IPv4 options")
			}
			size++
		default:
			if option.OptionLength < 2 || len(option.OptionData) != int(option.OptionLength)-2 {
				return errors.New("defrag: invalid IPv4 options")
			}
			size += int(option.OptionLength)
		}
		if size > 60 {
			return errors.New("defrag: invalid IPv4 options")
		}
	}
	if len(ip.Padding) > 60-size || size+len(ip.Padding) != int(ip.IHL)*4 || (len(ip.Contents) != 0 && len(ip.Contents) != int(ip.IHL)*4) {
		return errors.New("defrag: invalid IPv4 options or header length")
	}
	return nil
}

func sameIPv4Options(a, b *layers.IPv4) bool {
	if a.IHL != b.IHL || !bytes.Equal(a.Padding, b.Padding) || len(a.Options) != len(b.Options) {
		return false
	}
	for i, option := range a.Options {
		other := b.Options[i]
		if option.OptionType != other.OptionType || option.OptionLength != other.OptionLength || !bytes.Equal(option.OptionData, other.OptionData) {
			return false
		}
	}
	return true
}

// Capture decoders may borrow backing bytes. Retained state owns every slice,
// including options and the first header used after out-of-order completion.
func cloneIPv4Fragment(in *layers.IPv4) *layers.IPv4 {
	out := *in
	out.SrcIP = append([]byte(nil), in.SrcIP...)
	out.DstIP = append([]byte(nil), in.DstIP...)
	out.Contents = append([]byte(nil), in.Contents...)
	out.Payload = append([]byte(nil), in.Payload...)
	out.Padding = append([]byte(nil), in.Padding...)
	out.Options = append([]layers.IPv4Option(nil), in.Options...)
	for i := range out.Options {
		out.Options[i].OptionData = append([]byte(nil), in.Options[i].OptionData...)
	}
	return &out
}

// insert adds a fragment to the list and returns the reassembled packet
// if all fragments have been received.
func (fl *fragmentList) insert(in *layers.IPv4) (*layers.IPv4, error) {
	fragOffset := in.FragOffset * 8 // Convert to bytes

	// All overlap bytes have already been checked; equal-start fragments can
	// still add novel bytes and must not be silently treated as duplicates.
	if fragOffset >= fl.Highest {
		fl.List.PushBack(in)
	} else {
		inserted := false
		for e := fl.List.Front(); e != nil; e = e.Next() {
			frag := e.Value.(*layers.IPv4)
			if in.FragOffset < frag.FragOffset {
				fl.List.InsertBefore(in, e)
				inserted = true
				break
			}
		}
		if !inserted {
			fl.List.PushBack(in)
		}
	}

	// Calculate fragment payload length (IP length - IP header)
	fragLength := in.Length - uint16(in.IHL)*4

	// Update tracking counters
	if fl.Highest < fragOffset+fragLength {
		fl.Highest = fragOffset + fragLength
	}

	// Check if this is the final fragment
	if in.Flags&layers.IPv4MoreFragments == 0 {
		fl.FinalReceived = true
		fl.finalEnd = fragOffset + fragLength
	}

	// A complete datagram must cover every byte through the final fragment.
	if fl.FinalReceived {
		var covered uint16
		for e := fl.List.Front(); e != nil; e = e.Next() {
			frag := e.Value.(*layers.IPv4)
			start := frag.FragOffset * 8
			if start > covered {
				return nil, nil
			}
			end := start + uint16(len(frag.Payload))
			if end > covered {
				covered = end
			}
		}
		if covered == fl.finalEnd {
			return fl.build()
		}
	}

	return nil, nil
}

// build reassembles fragments into a complete IPv4 packet
func (fl *fragmentList) build() (*layers.IPv4, error) {
	var payload []byte
	var currentOffset uint16

	for e := fl.List.Front(); e != nil; e = e.Next() {
		frag := e.Value.(*layers.IPv4)
		fragOffset := frag.FragOffset * 8

		if fragOffset == currentOffset {
			// Normal case: fragment starts where we expect
			payload = append(payload, frag.Payload...)
			currentOffset += frag.Length - uint16(frag.IHL)*4
		} else if fragOffset < currentOffset {
			// Overlapping fragment: take only the new bytes
			startAt := currentOffset - fragOffset
			fragPayloadLen := frag.Length - uint16(frag.IHL)*4
			if startAt >= fragPayloadLen {
				// Completely overlapped, skip
				continue
			}
			payload = append(payload, frag.Payload[startAt:]...)
			currentOffset += fragPayloadLen - startAt
		} else {
			// Gap in fragments - reassembly failed
			return nil, errors.New("defrag: hole in fragment sequence")
		}
	}

	first := fl.List.Front().Value.(*layers.IPv4)
	if first.FragOffset != 0 || int(first.IHL)*4+len(payload) > IPv4MaximumSize {
		return nil, errors.New("defrag: invalid reassembled IPv4 header or length")
	}
	out := cloneIPv4Fragment(first)
	out.Length = uint16(int(first.IHL)*4 + len(payload))
	out.Flags, out.FragOffset, out.Checksum = 0, 0, 0
	// The old serialized contents describe a fragment. Serialization rebuilds
	// the complete header from the owned first-header fields/options/padding.
	out.Contents = nil
	out.Payload = payload

	return out, nil
}
