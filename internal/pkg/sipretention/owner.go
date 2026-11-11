// Package sipretention accounts producer-owned SIP payload allocations and
// metadata across parser, worker, and output handoffs. It measures active
// ownership, not allocator overhead or process RSS.
package sipretention

import (
	"errors"
	"math"
	"sync"
	"unsafe"
)

const DefaultPayloadBytes uint64 = 64 << 20
const DefaultMetadataBytes uint64 = 16 << 20

var ErrPayloadFull = errors.New("SIP retained payload allowance is full")
var ErrMetadataFull = errors.New("SIP retained metadata allowance is full")
var ErrTooLarge = errors.New("SIP retention allocation is not representable")
var ErrClosed = errors.New("SIP retention admission is closed")
var ErrReleased = errors.New("SIP retention lease is released")
var ErrShared = errors.New("shared SIP retention lease cannot be resized")

type Stats struct {
	PayloadBytes, MetadataBytes, PayloadLimit, MetadataLimit uint64
	PeakPayloadBytes, PeakMetadataBytes                      uint64
	PayloadRejected, MetadataRejected                        uint64
	CountersSaturated                                        bool
}

type Owner struct {
	mu     sync.Mutex
	stats  Stats
	closed bool
}

type claim struct {
	owner                   *Owner
	payload, metadata, refs uint64
}

// Lease is one owner's reference to an allocation claim. Retain returns a
// distinct handle; Release is idempotent for each handle.
type Lease struct {
	claim    *claim
	released bool
}

const ClaimMetadataBytes uint64 = uint64(unsafe.Sizeof(claim{}))
const LeaseMetadataBytes uint64 = uint64(unsafe.Sizeof(Lease{}))

// New applies typed zero defaults. A nil Owner is the compatibility unbounded
// implementation; production compositions inject one non-nil shared owner.
func New(payloadLimit, metadataLimit uint64) *Owner {
	if payloadLimit == 0 {
		payloadLimit = DefaultPayloadBytes
	}
	if metadataLimit == 0 {
		metadataLimit = DefaultMetadataBytes
	}
	return &Owner{stats: Stats{PayloadLimit: payloadLimit, MetadataLimit: metadataLimit}}
}

func (o *Owner) reserveLocked(payload, metadata uint64) error {
	if o.closed {
		return ErrClosed
	}
	if payload > o.stats.PayloadLimit-o.stats.PayloadBytes {
		o.reject(&o.stats.PayloadRejected)
		return ErrPayloadFull
	}
	if metadata > o.stats.MetadataLimit-o.stats.MetadataBytes {
		o.reject(&o.stats.MetadataRejected)
		return ErrMetadataFull
	}
	o.stats.PayloadBytes += payload
	o.stats.MetadataBytes += metadata
	o.stats.PeakPayloadBytes = max(o.stats.PeakPayloadBytes, o.stats.PayloadBytes)
	o.stats.PeakMetadataBytes = max(o.stats.PeakMetadataBytes, o.stats.MetadataBytes)
	return nil
}

func (o *Owner) reject(counter *uint64) {
	if *counter == math.MaxUint64 {
		o.stats.CountersSaturated = true
	} else {
		(*counter)++
	}
}

// Reserve preflights nonallocating native ownership callbacks. Release must use
// the exact same amounts; token-owning callers should prefer TryReserve.
func (o *Owner) Reserve(payload, metadata uint64) error {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.reserveLocked(payload, metadata)
}

func (o *Owner) releaseLocked(payload, metadata uint64) {
	if payload > o.stats.PayloadBytes || metadata > o.stats.MetadataBytes {
		panic("SIP retention release exceeds reservation")
	}
	o.stats.PayloadBytes -= payload
	o.stats.MetadataBytes -= metadata
}
func (o *Owner) Release(payload, metadata uint64) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.releaseLocked(payload, metadata)
}

func (o *Owner) TryReserve(payload, metadata uint64) (*Lease, error) {
	if o == nil {
		return nil, nil
	}
	if metadata > math.MaxUint64-ClaimMetadataBytes-LeaseMetadataBytes {
		return nil, ErrTooLarge
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.reserveLocked(payload, metadata+ClaimMetadataBytes+LeaseMetadataBytes); err != nil {
		return nil, err
	}
	return &Lease{claim: &claim{owner: o, payload: payload, metadata: metadata + ClaimMetadataBytes, refs: 1}}, nil
}

func (l *Lease) Owner() *Owner {
	if l == nil {
		return nil
	}
	return l.claim.owner
}

// Costs reports the shared allocation claim, excluding token bookkeeping.
// It supports preflighted replacement/transfer while the original stays live.
func (l *Lease) Costs() (payload, metadata uint64) {
	if l == nil {
		return 0, 0
	}
	o := l.claim.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	if l.released {
		return 0, 0
	}
	return l.claim.payload, l.claim.metadata - ClaimMetadataBytes
}

func (l *Lease) Retain() (*Lease, error) {
	if l == nil {
		return nil, nil
	}
	o := l.claim.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	if l.released {
		return nil, ErrReleased
	}
	if l.claim.refs == math.MaxUint64 {
		return nil, ErrTooLarge
	}
	// Accepted ownership can split while draining after admission closes.
	if LeaseMetadataBytes > o.stats.MetadataLimit-o.stats.MetadataBytes {
		o.reject(&o.stats.MetadataRejected)
		return nil, ErrMetadataFull
	}
	o.stats.MetadataBytes += LeaseMetadataBytes
	o.stats.PeakMetadataBytes = max(o.stats.PeakMetadataBytes, o.stats.MetadataBytes)
	l.claim.refs++
	return &Lease{claim: l.claim}, nil
}

// Resize changes an exclusive claim before its allocation is shared. Replacing
// a backing array still requires a second claim while old and new coexist.
func (l *Lease) Resize(payload, metadata uint64) error {
	if l == nil {
		return nil
	}
	if metadata > math.MaxUint64-ClaimMetadataBytes {
		return ErrTooLarge
	}
	o := l.claim.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	if l.released {
		return ErrReleased
	}
	if l.claim.refs != 1 {
		return ErrShared
	}
	metadata += ClaimMetadataBytes
	addPayload, addMetadata := uint64(0), uint64(0)
	if payload > l.claim.payload {
		addPayload = payload - l.claim.payload
	}
	if metadata > l.claim.metadata {
		addMetadata = metadata - l.claim.metadata
	}
	if err := o.reserveLocked(addPayload, addMetadata); err != nil {
		return err
	}
	if payload < l.claim.payload {
		o.releaseLocked(l.claim.payload-payload, 0)
	}
	if metadata < l.claim.metadata {
		o.releaseLocked(0, l.claim.metadata-metadata)
	}
	l.claim.payload, l.claim.metadata = payload, metadata
	return nil
}

func (l *Lease) Release() {
	if l == nil {
		return
	}
	o := l.claim.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	if l.released {
		return
	}
	l.released = true
	l.claim.refs--
	o.releaseLocked(0, LeaseMetadataBytes)
	if l.claim.refs == 0 {
		o.releaseLocked(l.claim.payload, l.claim.metadata)
	}
}

func (o *Owner) Snapshot() Stats {
	if o == nil {
		return Stats{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.stats
}
func (o *Owner) CloseAdmission() {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
}
