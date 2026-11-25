package packetqueuetelemetry

import (
	"crypto/rand"
	"math"
	"sync"

	"github.com/endorses/lippycat/api/gen/data"
)

const HoldingKinds = 5

type Holding struct {
	Kind                          data.PacketHoldingKind
	OwnerEpoch                    string
	ActiveOwners                  uint64
	Available                     bool
	PacketProducts, BatchSlots    uint64
	PacketCapacity, BatchCapacity *uint64
}

type holdingCell struct {
	owners, products, batches, packetCapacity, batchCapacity uint64
	unknownPacket, unknownBatch                              uint64
	invalid                                                  bool
}

// HoldingRegistry contains fixed role aggregates, never packet references or
// callbacks. All actual owner tokens, including retiring owners, contribute.
// References in different roles may overlap; these are not unique byte totals.
type HoldingRegistry struct {
	mu            sync.Mutex
	epoch         string
	cells         [HoldingKinds]holdingCell
	unrepresented [HoldingKinds]bool
}

type HoldingToken struct {
	registry                      *HoldingRegistry
	kind                          data.PacketHoldingKind
	products, batches             uint64
	packetCapacity, batchCapacity uint64
	packetKnown, batchKnown       bool
	closed                        bool
}

func NewHoldingRegistry() *HoldingRegistry { return &HoldingRegistry{epoch: rand.Text()} }

func (r *HoldingRegistry) Register(kind data.PacketHoldingKind, packetCapacity, batchCapacity *uint64) *HoldingToken {
	if r == nil || r.epoch == "" || kind < 1 || kind > HoldingKinds {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	index := int(kind) - 1
	cell := &r.cells[index]
	if r.unrepresented[index] || !checkedHoldingAdd(&cell.owners, 1, &cell.invalid) {
		r.unrepresented[index] = true
		return nil
	}
	t := &HoldingToken{registry: r, kind: kind}
	t.setLocked(0, 0, packetCapacity, batchCapacity, false)
	return t
}

func checkedHoldingAdd(target *uint64, value uint64, invalid *bool) bool {
	if value > math.MaxUint64-*target {
		*invalid = true
		return false
	}
	*target += value
	return true
}

func (t *HoldingToken) setLocked(products, batches uint64, packetCapacity, batchCapacity *uint64, remove bool) {
	c := &t.registry.cells[int(t.kind)-1]
	if remove {
		c.products -= t.products
		c.batches -= t.batches
		if !t.packetKnown {
			c.unknownPacket--
		} else {
			c.packetCapacity -= t.packetCapacity
		}
		if !t.batchKnown {
			c.unknownBatch--
		} else {
			c.batchCapacity -= t.batchCapacity
		}
	}
	checkedHoldingAdd(&c.products, products, &c.invalid)
	checkedHoldingAdd(&c.batches, batches, &c.invalid)
	if packetCapacity == nil {
		checkedHoldingAdd(&c.unknownPacket, 1, &c.invalid)
	} else {
		checkedHoldingAdd(&c.packetCapacity, *packetCapacity, &c.invalid)
	}
	if batchCapacity == nil {
		checkedHoldingAdd(&c.unknownBatch, 1, &c.invalid)
	} else {
		checkedHoldingAdd(&c.batchCapacity, *batchCapacity, &c.invalid)
	}
	t.products, t.batches = products, batches
	t.packetKnown, t.batchKnown = packetCapacity != nil, batchCapacity != nil
	if packetCapacity != nil {
		t.packetCapacity = *packetCapacity
	}
	if batchCapacity != nil {
		t.batchCapacity = *batchCapacity
	}
}

// Set replaces this token's actual contribution without taking a producer lock.
func (t *HoldingToken) Set(products, batches uint64, packetCapacity, batchCapacity *uint64) {
	if t == nil {
		return
	}
	r := t.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	if t.closed {
		return
	}
	// Once exact arithmetic becomes unrepresentable, keep the role unavailable
	// until all its owners retire; diagnostics never alter admission.
	if r.cells[int(t.kind)-1].invalid {
		return
	}
	t.setLocked(products, batches, packetCapacity, batchCapacity, true)
}

func (t *HoldingToken) Close() {
	if t == nil {
		return
	}
	r := t.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	if t.closed {
		return
	}
	t.closed = true
	c := &r.cells[int(t.kind)-1]
	c.owners--
	if c.owners == 0 {
		*c = holdingCell{}
		return
	}
	if !c.invalid {
		c.products -= t.products
		c.batches -= t.batches
		if !t.packetKnown {
			c.unknownPacket--
		} else {
			c.packetCapacity -= t.packetCapacity
		}
		if !t.batchKnown {
			c.unknownBatch--
		} else {
			c.batchCapacity -= t.batchCapacity
		}
	}
}

func (r *HoldingRegistry) Snapshot() ([]*Holding, bool) {
	if r == nil || r.epoch == "" {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*Holding
	for i, c := range r.cells {
		if c.owners == 0 && !r.unrepresented[i] {
			continue
		}
		h := &Holding{Kind: data.PacketHoldingKind(i + 1), OwnerEpoch: r.epoch, ActiveOwners: c.owners, Available: !c.invalid && !r.unrepresented[i], PacketProducts: c.products, BatchSlots: c.batches}
		if c.unknownPacket == 0 {
			h.PacketCapacity = cloneUint64(&c.packetCapacity)
		}
		if c.unknownBatch == 0 {
			h.BatchCapacity = cloneUint64(&c.batchCapacity)
		}
		out = append(out, h)
	}
	return out, true
}

// Hold creates a temporary contribution in the same producer role before its
// owner detaches a batch. It retains scalar observations only, never payloads.
func (t *HoldingToken) Hold(products, capacity uint64) *HoldingToken {
	if t == nil || products == 0 {
		return nil
	}
	one := uint64(1)
	held := t.registry.Register(t.kind, &capacity, &one)
	held.Set(products, 1, &capacity, &one)
	return held
}
