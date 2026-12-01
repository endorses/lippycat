// Package payloadbudget owns queue-scoped reservations for immutable packet
// backing arrays, encoded metadata payloads and opt-in normalization allowances.
// Parser state and unrelated metadata objects remain independently owned.
package payloadbudget

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"unsafe"
)

const DefaultBytes uint64 = 64 << 20

var ErrFull = errors.New("forwarding payload allowance is full")
var ErrTooLarge = errors.New("packet exceeds forwarding payload allowance")
var ErrClosed = errors.New("forwarding payload admission is closed")

// IsCapacityError identifies the current or intrinsic byte-limit failures.
// A caller that can retry must determine whether the product was abandoned.
func IsCapacityError(err error) bool {
	return errors.Is(err, ErrFull) || errors.Is(err, ErrTooLarge)
}

type allocationKey struct {
	address uintptr
	length  uint64
}

type Pool struct {
	mu            sync.Mutex
	ownerEpoch    string // immutable diagnostic identity, never admission authority
	limit, used   uint64
	diskCredit    uint64 // subset of used not yet transferred to retained arrays
	metadataBytes uint64 // separate pre-admitted normalization allowance
	allocations   map[allocationKey]*allocation
	tree          *allocation
	nextSerial    uint64
	changed       chan struct{}
	closed        bool
}

type Lease struct {
	pool   *Pool
	inline [4]*allocation
	nodes  []*allocation
	once   sync.Once
}

type Snapshot struct{ Bytes, Limit, Allocations uint64 }

// OwnerEpoch is immutable after successful construction; reads do not create an
// owner and the value never participates in admission or durable identity.
func (p *Pool) OwnerEpoch() string {
	if p == nil {
		return ""
	}
	return p.ownerEpoch
}

// ReservationSnapshot separates unique retained array backing from conservative
// disk replay credit and metadata allowances. ReservedBytes is their exact sum under the pool lock.
// Input-lane reservations overlap this owner and must never be added to it.
type ReservationSnapshot struct {
	OwnerEpoch                                                                           string
	ReservedBytes, BackingBytes, DiskCreditBytes, MetadataBytes, Limit, AllocationGroups uint64
}

// New returns nil for legacy unbounded callers. Production owners supply an
// explicit positive limit and share the owner across their queue generations.
func New(limit uint64) *Pool {
	if limit == 0 {
		return nil
	}
	return &Pool{ownerEpoch: rand.Text(), limit: limit, allocations: make(map[allocationKey]*allocation), changed: make(chan struct{})}
}

// PhysicalBacking supplies the immutable backing of either one physical record
// or a packed group of fragment records. Both owners return nil for a nil receiver.
type PhysicalBacking interface {
	Data() []byte
}

func payloadArrays(original PhysicalBacking, analysis []byte, extra, metadata []byte) ([4][]byte, uint8) {
	var arrays [4][]byte
	var count uint8
	if original != nil && len(original.Data()) != 0 {
		arrays[0] = original.Data()
		count = 1
	}
	for _, data := range [][]byte{analysis, extra, metadata} {
		if len(data) == 0 {
			continue
		}
		contained := false
		next := uintptr(unsafe.Pointer(unsafe.SliceData(data)))
		for i := uint8(0); i < count; i++ {
			base := uintptr(unsafe.Pointer(unsafe.SliceData(arrays[i])))
			if next >= base && next-base <= uintptr(len(arrays[i])) && uintptr(len(data)) <= uintptr(len(arrays[i]))-(next-base) {
				contained = true
				break
			}
		}
		if !contained {
			arrays[count] = data
			count++
		}
	}
	return arrays, count
}

func (p *Pool) tryAcquire(original PhysicalBacking, analysis []byte, extra, metadata []byte) (*Lease, <-chan struct{}, error) {
	if p == nil {
		return nil, nil, nil
	}
	arrays, count := payloadArrays(original, analysis, extra, metadata)
	return p.tryAcquireSpans(arrays[:count])
}

func (p *Pool) tryAcquireSpans(arrays [][]byte) (*Lease, <-chan struct{}, error) {
	if p == nil {
		return nil, nil, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, p.changed, ErrClosed
	}
	groups, needed, err := p.planArrays(arrays)
	if err != nil {
		return nil, p.changed, err
	}
	if needed > p.limit-p.used {
		return nil, p.changed, ErrFull
	}
	p.used += needed
	return p.commitGroups(groups), p.changed, nil
}

func (p *Pool) TryAcquire(original PhysicalBacking, analysis []byte) (*Lease, error) {
	lease, _, err := p.tryAcquire(original, analysis, nil, nil)
	return lease, err
}
func (p *Pool) Acquire(ctx context.Context, original PhysicalBacking, analysis []byte) (*Lease, error) {
	return p.AcquireUntil(ctx, original, analysis, nil, nil)
}

// AcquireUntil also observes source/input retirement without closing a shared pool.
func (p *Pool) AcquireUntil(ctx context.Context, original PhysicalBacking, analysis []byte, ownerDone, admissionDone <-chan struct{}) (*Lease, error) {
	return p.AcquireUntilWithExtra(ctx, original, analysis, nil, ownerDone, admissionDone)
}
func (p *Pool) AcquireUntilWithExtra(ctx context.Context, original PhysicalBacking, analysis, extra []byte, ownerDone, admissionDone <-chan struct{}) (*Lease, error) {
	for {
		select {
		case <-ownerDone:
			return nil, ErrClosed
		case <-admissionDone:
			return nil, ErrClosed
		default:
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lease, changed, err := p.tryAcquire(original, analysis, extra, nil)
		if !errors.Is(err, ErrFull) {
			return lease, err
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ownerDone:
			return nil, ErrClosed
		case <-admissionDone:
			return nil, ErrClosed
		}
	}
}
func (l *Lease) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		p := l.pool
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, node := range l.nodes {
			entry := node.root()
			entry.refs--
			if entry.refs == 0 {
				p.used -= entry.key.length
				p.tree = removeInterval(p.tree, entry.key.address)
				delete(p.allocations, entry.key)
				entry.data = nil
				entry.left, entry.right = nil, nil
			}
		}
		clear(l.nodes)
		l.nodes = nil

		close(p.changed)
		p.changed = make(chan struct{})
	})
}
func (p *Pool) Snapshot() Snapshot {
	s := p.ReservationSnapshot()
	return Snapshot{s.ReservedBytes, s.Limit, s.AllocationGroups}
}

func (p *Pool) ReservationSnapshot() ReservationSnapshot {
	if p == nil {
		return ReservationSnapshot{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return ReservationSnapshot{OwnerEpoch: p.ownerEpoch, ReservedBytes: p.used, BackingBytes: p.used - p.diskCredit - p.metadataBytes, DiskCreditBytes: p.diskCredit, MetadataBytes: p.metadataBytes, Limit: p.limit, AllocationGroups: uint64(len(p.allocations))}
}
func (p *Pool) CloseAdmission() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.closed = true
		close(p.changed)
		p.changed = make(chan struct{})
	}
}

func keyFor(data []byte) allocationKey {
	return allocationKey{uintptr(unsafe.Pointer(unsafe.SliceData(data))), uint64(len(data))}
}

// TryAcquireWithExtra also accounts a protocol observation's separately cloned
// full-packet array; parsed metadata and attribute storage remain independent.
func (p *Pool) TryAcquireWithExtra(original PhysicalBacking, analysis, extra []byte) (*Lease, error) {
	lease, _, err := p.tryAcquire(original, analysis, extra, nil)
	return lease, err
}

// TryAcquireWithMetadata accounts independent protocol and encoded metadata
// payload arrays under the same queue owner, deduplicating overlapping views.
func (p *Pool) TryAcquireWithMetadata(original PhysicalBacking, analysis, extra, metadata []byte) (*Lease, error) {
	lease, _, err := p.tryAcquire(original, analysis, extra, metadata)
	return lease, err
}
