//go:build hunter || tap || all

package email

import (
	"fmt"
	"math"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
)

// Evidence belongs to still-live semantic state, independently of a captured
// original's output lease. It is not a retransmission history. Every descriptor
// and backing allocation uses the session's existing metadata reservation.
type nativeMailEvidence struct {
	control    *hunterPOP3Control
	owners     *nativeMailEvidenceOwner
	blocks     *nativeMailEvidenceBlock
	classified [2]int64
}
type nativeMailEvidenceOwner struct {
	next                 *nativeMailEvidenceOwner
	dependency           *nativeMailEvidenceOwner
	id                   int64
	pending, graph, dead bool
	refs                 int
}
type nativeMailEvidenceSequence struct {
	begin, end int
	sequence   reassembly.Sequence
}
type nativeMailEvidenceBlock struct {
	next       *nativeMailEvidenceBlock
	edges      *nativeMailEvidenceEdge
	data       []byte
	sequences  []nativeMailEvidenceSequence
	begin, end int64
	direction  int
	bytes      int
}
type nativeMailEvidenceEdge struct {
	begin, end int64
	next       *nativeMailEvidenceEdge
	owner      *nativeMailEvidenceOwner
}

func (e *nativeMailEvidence) newOwner(id int64, dependency *nativeMailEvidenceOwner) (*nativeMailEvidenceOwner, error) {
	if !e.control.quota.Grow(int(unsafe.Sizeof(nativeMailEvidenceOwner{}))) {
		return nil, fmt.Errorf("native mail evidence owner refused")
	}
	owner := &nativeMailEvidenceOwner{id: id, pending: true, dependency: dependency, next: e.owners}
	if dependency != nil {
		dependency.refs++
	}
	e.owners = owner
	return owner, nil
}
func (e *nativeMailEvidence) owner(id int64) *nativeMailEvidenceOwner {
	for owner := e.owners; owner != nil; owner = owner.next {
		if owner.id == id && !owner.dead {
			return owner
		}
	}
	return nil
}
func (e *nativeMailEvidence) append(sg reassembly.ScatterGather, dir int, begin int64) error {
	e.prune()
	count, _ := sg.Lengths()
	if count == 0 {
		return nil
	}
	if count < 0 || int64(count) > math.MaxInt64-begin {
		return fmt.Errorf("native mail evidence offset exhausted")
	}
	if err := e.validateAdvance(dir, begin, count); err != nil {
		e.control.failed.Store(true)
		return err
	}
	spans, covered := 0, 0
	valid := reassembly.ForEachSequenceRange(sg, func(lo, hi int, _ reassembly.Sequence) {
		if lo == covered && hi > lo && hi <= count {
			covered = hi
			spans++
		} else {
			covered = -1
		}
	})
	if !valid || covered != count || spans == 0 {
		return fmt.Errorf("native mail evidence sequence unavailable")
	}
	fixed := int(unsafe.Sizeof(nativeMailEvidenceBlock{}))
	spanBytes := int(unsafe.Sizeof(nativeMailEvidenceSequence{}))
	if count > math.MaxInt-fixed || spans > (math.MaxInt-fixed-count)/spanBytes {
		return fmt.Errorf("native mail evidence size exhausted")
	}
	bytes := fixed + count + spans*spanBytes
	if !e.control.quota.Grow(bytes) {
		return fmt.Errorf("native mail evidence retained bytes refused")
	}
	block := &nativeMailEvidenceBlock{direction: dir, begin: begin, end: begin + int64(count), bytes: bytes, next: e.blocks, data: make([]byte, count), sequences: make([]nativeMailEvidenceSequence, 0, spans)}
	copy(block.data, sg.Fetch(count))
	reassembly.ForEachSequenceRange(sg, func(lo, hi int, seq reassembly.Sequence) {
		block.sequences = append(block.sequences, nativeMailEvidenceSequence{lo, hi, seq})
	})
	e.blocks = block
	return nil
}
func (e *nativeMailEvidence) classify(dir int, begin, end int64, owner *nativeMailEvidenceOwner) error {
	if begin < 0 || end < begin || begin > e.classified[dir] {
		return fmt.Errorf("native mail evidence classification gap")
	}
	if owner != nil {
		for block := e.blocks; block != nil; block = block.next {
			if block.direction != dir || block.end <= begin || block.begin >= end {
				continue
			}
			lo, hi := max(block.begin, begin), min(block.end, end)
			found := false
			for edge := block.edges; edge != nil; edge = edge.next {
				if edge.owner == owner && edge.begin <= hi && edge.end >= lo {
					edge.begin = min(edge.begin, lo)
					edge.end = max(edge.end, hi)
					found = true
					break
				}
			}
			if found {
				continue
			}

			if !e.control.quota.Grow(int(unsafe.Sizeof(nativeMailEvidenceEdge{}))) {
				return fmt.Errorf("native mail evidence edge refused")
			}
			block.edges = &nativeMailEvidenceEdge{owner: owner, next: block.edges, begin: lo, end: hi}
		}
	}
	if end > e.classified[dir] {
		e.classified[dir] = end
	}
	return nil
}
func (e *nativeMailEvidence) prune() {
	// Dependency references flow from FETCH metadata to its captured mailbox
	// selection. Iterate to retire a dependency in this same checkpoint.
	for changed := true; changed; {
		changed = false
		for owner := e.owners; owner != nil; owner = owner.next {
			if owner.dead || owner.pending || owner.refs != 0 {
				continue
			}
			if owner.graph && e.control.g.processor.store.graphOwnerRetained(e.control.g.session, owner.id) {
				continue
			}
			owner.dead = true
			changed = true
			if owner.dependency != nil {
				owner.dependency.refs--
				owner.dependency = nil
			}
		}
	}
	blocks := &e.blocks
	for *blocks != nil {
		block := *blocks
		edges := &block.edges
		for *edges != nil {
			edge := *edges
			if !edge.owner.dead {
				edges = &edge.next
				continue
			}
			*edges = edge.next
			edge.next = nil
			edge.owner = nil
			e.shrink(int(unsafe.Sizeof(nativeMailEvidenceEdge{})))
		}
		if block.edges != nil || block.end > e.classified[block.direction] {
			blocks = &block.next
			continue
		}
		*blocks = block.next
		block.next = nil
		block.data = nil
		block.sequences = nil
		e.shrink(block.bytes)
	}
	owners := &e.owners
	for *owners != nil {
		owner := *owners
		if !owner.dead {
			owners = &owner.next
			continue
		}
		*owners = owner.next
		owner.next = nil
		e.shrink(int(unsafe.Sizeof(nativeMailEvidenceOwner{})))
	}
}
func (e *nativeMailEvidence) shrink(bytes int) {
	if !e.control.quota.Shrink(bytes) {
		panic("native mail evidence reservation mismatch")
	}
}
func (e *nativeMailEvidence) compare(dir int, seq reassembly.Sequence, incoming []byte) int {
	e.prune()
	different := 0
	// Count each incoming byte once even when retained indivisible chunks share
	// an original TCP sequence region through conservative semantic ownership.
	for i, value := range incoming {
		found := false
		for block := e.blocks; block != nil && !found; block = block.next {
			if block.direction != dir {
				continue
			}
			for _, span := range block.sequences {
				offset := span.sequence.Difference(seq.Add(i))
				if offset >= 0 && offset < span.end-span.begin && e.liveByte(block, block.begin+int64(span.begin+offset)) && block.data[span.begin+offset] != value {
					different++
					found = true
					break
				}
			}
		}
	}
	return different
}
func (e *nativeMailEvidence) clear() {
	e.blocks = nil
	e.owners = nil
	e.control = nil
	// The enclosing reservation releases all remaining evidence in one terminal
	// operation after callbacks and graph settlement have joined.
}
func (s *MailBufferStore) graphOwnerRetained(session *MailBufferSession, id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	graph := sessionMailGraph(session)
	return s.ownsLocked(session) && !session.failed && graph != nil && graph.owner(id) != nil
}

func (e *nativeMailEvidence) liveByte(block *nativeMailEvidenceBlock, position int64) bool {
	if position >= e.classified[block.direction] {
		return true
	}
	for edge := block.edges; edge != nil; edge = edge.next {
		if position >= edge.begin && position < edge.end {
			return true
		}
	}
	return false
}

// A still-owned semantic source cannot be mapped unambiguously once new input
// reaches TCP's inherent serial half-space. Refuse the whole incoming chunk
// before interpreting it; released allocation prefixes impose no history gate.
func (e *nativeMailEvidence) validateAdvance(dir int, begin int64, count int) error {
	if count <= 0 {
		return nil
	}
	if begin < 0 || int64(count) > math.MaxInt64-begin {
		return fmt.Errorf("native mail evidence offset exhausted")
	}
	last := begin + int64(count) - 1
	for block := e.blocks; block != nil; block = block.next {
		if block.direction != dir {
			continue
		}
		earliest := block.end
		if block.end > e.classified[dir] {
			earliest = max(block.begin, e.classified[dir])
		}
		for edge := block.edges; edge != nil; edge = edge.next {
			earliest = min(earliest, edge.begin)
		}
		if earliest < block.end && last >= earliest && last-earliest >= 1<<31 {
			return fmt.Errorf("native mail evidence TCP serial window exhausted")
		}
	}
	return nil
}
