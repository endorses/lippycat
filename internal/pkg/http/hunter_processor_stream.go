//go:build hunter || tap || all

package http

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type hunterHTTPOriginalMapping struct {
	id          HTTPOriginalID
	direction   int
	sequence    reassembly.Sequence
	length      int
	begin, end  int64
	registered  bool
	reservation *HunterMetadataReservation
	next        *hunterHTTPOriginalMapping
}
type hunterHTTPConnection struct {
	namespace              string
	netFlow, transportFlow gopacket.Flow
	reassembly.Stream
	processor           *HTTPPacketProcessor
	session             *HunterBufferSession
	quota               *HunterMetadataReservation
	filter              *ContentFilter
	localGeneration     uint64
	first               *hunterHTTPContext
	mu                  sync.Mutex
	origin              [2]reassembly.Sequence
	known               [2]bool
	delivered, released [2]int64
	mappings            *hunterHTTPOriginalMapping
	requestObserver     RequestCompletionObserver
	requestMarks        [2]*requestCompletionMark
	requestMarksTail    [2]*requestCompletionMark
	requestMarksFailed  [2]bool
	failed              atomic.Bool
	replay              bool
	lastRetention       time.Time
	lastRetentionKnown  bool
	expiryFenced        bool
	endOnce             sync.Once
}

func httpHunterDirection(dir reassembly.TCPFlowDirection) int {
	if dir == reassembly.TCPDirClientToServer {
		return 0
	}
	return 1
}
func (g *hunterHTTPConnection) positive() bool     { return g.filter != nil && g.filter.HasFilters() }
func (g *hunterHTTPConnection) fail(reason string) { g.failWithIncomingLoss(reason, 0) }

// incoming counts only an original rejected before the store can account for it.
func (g *hunterHTTPConnection) failWithIncomingLoss(reason string, incoming uint64) {
	if g.failed.CompareAndSwap(false, true) {
		invalidated := g.processor.store.AbortCount(g.session)
		g.processor.recordLoss(reason, invalidated+incoming)
		g.processor.drainPublication()
	}
}
func (g *hunterHTTPConnection) retain(tcp *layers.TCP, dir reassembly.TCPFlowDirection, ac *hunterHTTPContext) (uint64, error) {
	if g.failed.Load() {
		return 1, fmt.Errorf("HTTP interpretation unavailable")
	}
	if len(tcp.Payload) == 0 && g.positive() {
		return 0, nil
	}
	id, err := g.processor.store.Buffer(g.session, ac.info)
	if err != nil {
		return 1, err
	}
	// Independent packet-local IP/empty-policy proof must be probed before a
	// worker can classify or stop this observation. HTTP-only candidates do not
	// match this probe and remain retained for completed owner selection.
	if !g.positive() {
		if err := g.drainOriginal(id); err != nil {
			return 0, err
		}
	}
	index := httpHunterDirection(dir)
	if len(tcp.Payload) == 0 {
		err := g.processor.store.Register(g.session, id, HTTPOriginalRange{Direction: index})
		if errors.Is(err, ErrHTTPOriginalUnavailable) {
			return 0, nil
		}
		return 0, err
	}
	n := int(unsafe.Sizeof(hunterHTTPOriginalMapping{})) + int(unsafe.Sizeof(hunterHTTPContext{}))

	reservation, err := g.processor.store.ReserveMetadata(g.session, n)
	if err != nil {
		_, lost := g.processor.store.dropOriginal(g.session, id)
		if lost {
			return 1, err
		}
		return 0, err
	}
	sequence := reassembly.Sequence(tcp.Seq)
	if tcp.SYN {
		sequence = sequence.Add(1)
	}
	record := &hunterHTTPOriginalMapping{id: id, direction: index, sequence: sequence, length: len(tcp.Payload), reservation: reservation}
	g.mu.Lock()
	defer g.mu.Unlock()
	record.next = g.mappings
	g.mappings = record
	if g.known[index] {
		return 0, g.register(record)
	}
	return 0, nil
}
func (g *hunterHTTPConnection) logical(index int, sequence reassembly.Sequence) (int64, bool) {
	reference := g.delivered[index]
	delta := int64(g.origin[index].Add(int(reference)).Difference(sequence))
	if delta > 0 && reference > math.MaxInt64-delta || delta < 0 && reference < -delta {
		return 0, false
	}
	return reference + delta, true
}

// register runs under g.mu. Native delivery may trim an earlier prefix from a
// retransmission; that whole original cannot acquire authority for omitted bytes.
func (g *hunterHTTPConnection) register(record *hunterHTTPOriginalMapping) error {
	begin, ok := g.logical(record.direction, record.sequence)
	if !ok || begin < 0 || int64(record.length) > math.MaxInt64-begin {
		g.processor.store.DropOriginal(g.session, record.id)
		record.registered = true
		record.end = 0
		return nil
	}
	record.begin, record.end = begin, begin+int64(record.length)
	err := g.processor.store.Register(g.session, record.id, HTTPOriginalRange{Direction: record.direction, Begin: record.begin, End: record.end})
	if errors.Is(err, ErrHTTPOriginalUnavailable) {
		g.processor.store.DropOriginal(g.session, record.id)
		record.end = 0
		err = nil
	}
	if err == nil {
		record.registered = true
	}
	return err
}
func (g *hunterHTTPConnection) Accept(tcp *layers.TCP, ci gopacket.CaptureInfo, dir reassembly.TCPFlowDirection, next reassembly.Sequence, start *bool, input reassembly.AssemblerContext) bool {
	ac, ok := input.(*hunterHTTPContext)
	if !ok || ac.key != g.session.Key() || ac.localGeneration != g.localGeneration {
		g.failWithIncomingLoss("namespace_collision", 1)
		return false
	}
	// Completed parser boundaries and failed generations have no further HTTP
	// authority. Original-local IP/empty-policy evidence remains independently
	// available without a local positive selector, using a fresh raw-only owner.
	if g.failed.Load() || g.directionStopped(dir) {
		if !g.positive() {
			g.processor.forwardIndependentOriginal(ac.info)
		}
		return false
	}
	// Reuse the connection's already charged immutable routing text after
	// checking identity, before native queued pages can retain this context.
	ac.key = g.session.Key()
	ac.namespace = g.namespace
	ac.owner = g
	if ac == g.first {
		g.first = nil
	} else if incoming, err := g.retain(tcp, dir, ac); err != nil {
		g.failWithIncomingLoss("original_limit", incoming)
		return false
	}
	accepted := g.Stream.Accept(tcp, ci, dir, next, start, ac)
	if accepted && ac.replay {
		g.mu.Lock()
		if ac.retentionKnown && (!g.lastRetentionKnown || ac.retentionTime.After(g.lastRetention)) {
			g.lastRetention = ac.retentionTime
			g.lastRetentionKnown = true
		}
		g.mu.Unlock()
	}
	if !accepted && g.directionStopped(dir) {
		return false
	}
	if !accepted {
		// Refused NewHalf has no registry entry for factory shutdown to discover.
		// Fence future admissions before retiring a worker-free observer owner.
		g.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.QueueOverflow})
		if native, ok := g.Stream.(*nativeHTTPConnection); ok {
			native.lifecycle.Lock()
			idle := native.workers == 0
			native.lifecycle.Unlock()
			if idle {
				g.EndHTTPStream()
			}
		}
	}
	return accepted
}
func (g *hunterHTTPConnection) directionStopped(dir reassembly.TCPFlowDirection) bool {
	index := httpHunterDirection(dir)
	store := g.processor.store
	if native, ok := g.Stream.(*nativeHTTPConnection); ok {
		server := native.firstIsServer != (dir == reassembly.TCPDirServerToClient)
		if begin, stopped := native.control.StoppedOffset(server); stopped {
			store.StopDirection(g.session, index, begin)
		}
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.valid(g.session) && !g.session.failed && (g.session.ended || g.session.stopped[index])
}

func (g *hunterHTTPConnection) ReassembledSG(sg reassembly.ScatterGather, ac reassembly.AssemblerContext) {
	g.mu.Lock()
	expired := g.expiryFenced
	g.mu.Unlock()
	if expired {
		// An idle flush may expose queued gaps. These bytes no longer have HTTP
		// authority; do not turn their retirement into a global integrity failure
		// which would revoke earlier completed originals already in producer custody.
		return
	}
	g.Stream.ReassembledSG(sg, ac)
	g.releaseObserved()
}
func (g *hunterHTTPConnection) ReassemblyDiscontinuity(d reassembly.Discontinuity) {
	g.mu.Lock()
	expired := g.expiryFenced
	g.mu.Unlock()
	if expired {
		return
	}
	g.fail("integrity")
	if handler, ok := g.Stream.(interface {
		ReassemblyDiscontinuity(reassembly.Discontinuity)
	}); ok {
		handler.ReassemblyDiscontinuity(d)
	}
}
func (g *hunterHTTPConnection) CompareRetainedOverlap(dir reassembly.TCPFlowDirection, seq reassembly.Sequence, incoming []byte) int {
	if compare, ok := g.Stream.(interface {
		CompareRetainedOverlap(reassembly.TCPFlowDirection, reassembly.Sequence, []byte) int
	}); ok {
		return compare.CompareRetainedOverlap(dir, seq, incoming)
	}
	return 0
}
func (g *hunterHTTPConnection) CompareHTTPRetainedOverlap(dir reassembly.TCPFlowDirection, seq reassembly.Sequence, incoming []byte) int {
	index := httpHunterDirection(dir)
	g.mu.Lock()
	known := g.known[index]
	begin, valid := g.logical(index, seq)
	g.mu.Unlock()
	if !known || !valid || begin < 0 {
		return 0
	}
	differing := g.processor.store.CompareRetainedOverlap(g.session, index, begin, incoming)
	if differing > 0 {
		g.fail("conflicting_overlap")
	}
	return differing
}
func (g *hunterHTTPConnection) ObserveHTTPStream(sg reassembly.ScatterGather, _ reassembly.AssemblerContext) error {
	dir, _, _, skip := sg.Info()
	if skip > 0 {
		g.fail("sequence_gap")
		return fmt.Errorf("HTTP sequence gap")
	}
	n, _ := sg.Lengths()
	if n == 0 {
		return nil
	}
	if g.failed.Load() {
		return fmt.Errorf("HTTP interpretation unavailable")
	}
	index := httpHunterDirection(dir)
	g.mu.Lock()
	defer g.mu.Unlock()
	if int64(n) > math.MaxInt64-g.delivered[index] {
		g.fail("metadata_limit")
		return fmt.Errorf("HTTP retained stream offset overflow")
	}
	at, valid := 0, true
	coverage := reassembly.ForEachSequenceRange(sg, func(begin, end int, sequence reassembly.Sequence) {
		if begin != at || end < begin || end > n {
			valid = false
			return
		}
		if !g.known[index] {
			g.origin[index] = sequence.Add(-int(g.delivered[index]) - begin)
			g.known[index] = true
		}
		if g.origin[index].Add(int(g.delivered[index])+begin) != sequence {
			valid = false
		}
		at = end
	})
	if !coverage || !valid || at != n {
		g.fail("sequence_mapping")
		return fmt.Errorf("HTTP native sequence mapping unavailable")
	}
	for record := g.mappings; record != nil; record = record.next {
		if record.direction == index && !record.registered {
			if err := g.register(record); err != nil {
				g.fail("original_mapping")
				return err
			}
		}
	}
	if native, ok := g.Stream.(*nativeHTTPConnection); ok && native.firstIsServer == (dir == reassembly.TCPDirServerToClient) {
		g.recordRequestCompletionMarks(index, sg)
	}
	g.delivered[index] += int64(n)
	return nil
}

func (g *hunterHTTPConnection) NewHTTPReaderRetention(reassembly.TCPFlowDirection) capture.TCPReaderRetention {
	// This claim outlives semantic comparison if a pipe write still owns the
	// chunk. Reader storage charges payload and dynamic range descriptors here;
	// ObserveHTTPStream must not charge those copied bytes a second time.
	claim, err := g.processor.store.ReserveMetadata(g.session, 0)
	if err != nil {
		return nil
	}
	return claim
}
func (g *hunterHTTPConnection) releaseObserved() {
	g.mu.Lock()
	defer g.mu.Unlock()
	at := &g.mappings
	for *at != nil {
		record := *at
		if record.registered && record.end <= g.delivered[record.direction] {
			*at = record.next
			record.reservation.Release()
		} else {
			at = &record.next
		}
	}
}
func (g *hunterHTTPConnection) CompleteHTTPMessage(dir reassembly.TCPFlowDirection, begin, end int64, m *types.HTTPMetadata) {
	if g.failed.Load() {
		return
	}
	index := httpHunterDirection(dir)
	id := HTTPOwnerID{Direction: index, HeaderBegin: begin}
	if err := g.processor.store.Cover(g.session, HTTPOriginalRange{Direction: index, Begin: begin, End: end}, id); err != nil {
		g.fail("coverage")
		return
	}
	accepted := !g.positive() || g.filter.Match(m)
	if accepted && g.requestObserver != nil && !m.IsServer {
		if _, valid := httpMetadataSize(m, g.processor.store.cfg.MaxBodySize); valid {
			// Keep the request owner unresolved until event admission. The
			// ordered raw publisher can then reach a response only after its
			// request has reached downstream transaction coalescing.
			g.observeHTTPRequest(id, end, m)
		}
	}
	if err := g.processor.store.Resolve(g.session, id, m, accepted); err != nil {
		g.fail("completion")
		return
	}
	g.drain()
}
func (g *hunterHTTPConnection) StopHTTPDirection(dir reassembly.TCPFlowDirection, begin int64) {
	g.processor.store.StopDirection(g.session, httpHunterDirection(dir), begin)
	g.drain()
}
func (g *hunterHTTPConnection) FailHTTPStream() { g.fail("integrity") }
func (g *hunterHTTPConnection) ReleaseHTTPMessage(dir reassembly.TCPFlowDirection, end int64) {
	index := httpHunterDirection(dir)
	g.mu.Lock()
	end = min(end, g.delivered[index])
	if end > g.released[index] {
		g.released[index] = end
	}
	g.releaseRequestCompletionMarks(index, end)
	g.mu.Unlock()
	if err := g.processor.store.RetireReleasedThrough(g.session, index, end); err != nil {
		g.fail("history_retirement")
	}
}
func (g *hunterHTTPConnection) EndHTTPStream() {
	g.endOnce.Do(func() {
		g.drain()
		g.processor.store.End(g.session)
		g.processor.store.WorkerDone(g.session)
		g.drain()
		g.mu.Lock()
		for dir := range g.requestMarks {
			g.releaseRequestCompletionMarks(dir, math.MaxInt64)
		}
		for g.mappings != nil {
			record := g.mappings
			g.mappings = record.next
			record.reservation.Release()
		}
		g.mu.Unlock()
		g.processor.endPublication(g)
	})
}
func (g *hunterHTTPConnection) drain() { g.processor.drainPublication() }
func (g *hunterHTTPConnection) drainOriginal(id HTTPOriginalID) error {
	// Freeze independent authority before native framing can reject this packet.
	// Its already charged lease waits on the shared capture-order frontier.
	_, err := g.processor.store.AcquireIndependentID(g.session, id)
	g.processor.drainPublication()
	return err
}
func (g *hunterHTTPConnection) forwardLease(ctx context.Context, lease *HunterOriginalLease) bool {
	selected := lease.Selected()
	if selected.ForwardRetained == nil {
		lease.Release()
		g.failWithIncomingLoss("retained_forwarder", 1)
		return false
	}
	metadata, quota, err := g.transportMetadata(lease)
	if err != nil {
		lease.Release()
		g.failWithIncomingLoss("metadata_limit", 1)
		return false
	}
	p, local := g.processor, g.localGeneration
	guard := func() bool {
		p.filterMu.RLock()
		current := p.localGeneration == local
		p.filterMu.RUnlock()
		return current && lease.Valid()
	}
	release := func() {
		if quota != nil {
			quota.Release()
		}
		lease.Release()
	}
	info := lease.Info()
	if g.processor.finitePublication.Load() && selected.ForwardDetached != nil {
		err = selected.ForwardDetached(ctx, info, metadata, guard, release)
	} else {
		err = selected.ForwardRetained(info, metadata, guard, release)
	}
	if err != nil {
		release()
		if !errors.Is(err, ErrHTTPSelectionRejected) {
			g.processor.recordLoss("forward", 1)
		}
	} else {
		g.processor.forwarded.Add(1)
	}
	return true
}

// Metadata projection borrows immutable owner text until the producer releases
// the lease. Body preview owns one bounded byte copy. Finite publication also
// retains one per-original flow descriptor and IP strings while it waits.
func (g *hunterHTTPConnection) transportMetadata(lease *HunterOriginalLease) (*data.PacketMetadata, *HunterMetadataReservation, error) {
	extra := 0
	if g.processor.finitePublication.Load() {
		const maxIPv6Text = len("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
		extra = int(unsafe.Sizeof(data.PacketMetadata{})) + 2*maxIPv6Text
	}
	owners := lease.Owners()
	if len(owners) != 1 {
		if extra == 0 {
			return nil, nil, nil
		}
		q, err := g.processor.store.ReserveMetadata(g.session, extra)
		return nil, q, err
	}
	m := owners[0].Metadata
	n := extra + int(unsafe.Sizeof(data.PacketMetadata{})) + int(unsafe.Sizeof(data.HTTPMetadata{})) + len(m.BodyPreview) + 3*int(unsafe.Sizeof(uintptr(0)))
	q, err := g.processor.store.ReserveMetadata(g.session, n)
	if err != nil {
		return nil, nil, err
	}
	wire := &data.HTTPMetadata{Type: m.Type, IsServer: m.IsServer, Method: m.Method, Path: m.Path, Version: m.Version, StatusCode: uint32(m.StatusCode), StatusReason: m.StatusReason, Host: m.Host, Server: m.Server, ContentType: m.ContentType, ContentLength: m.ContentLength, UserAgent: m.UserAgent, RequestTime: m.RequestTime, ResponseTime: m.ResponseTime, IsHttps: m.IsHTTPS, HasAuth: m.HasAuth, CorrelatedResponse: m.CorrelatedResponse, RequestResponseTimeMs: m.RequestResponseTimeMs, QueryString: m.QueryString, BodyPreview: []byte(m.BodyPreview), BodySize: uint64(m.BodySize), BodyTruncated: m.BodyTruncated}

	// HTTP obs-text is valid on the wire but cannot inhabit protobuf strings.
	// Selection already used the original parsed values; omit only enrichment.
	for _, text := range []*string{&wire.Type, &wire.Method, &wire.Path, &wire.Version, &wire.StatusReason, &wire.Host, &wire.Server, &wire.ContentType, &wire.UserAgent, &wire.QueryString} {
		if !utf8.ValidString(*text) {
			*text = ""
		}
	}
	return &data.PacketMetadata{Http: wire}, q, nil
}
