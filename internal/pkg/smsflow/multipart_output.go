package smsflow

import (
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sms"
)

// MultipartOutput opts a queued sink into verification after the controller
// releases a keyword-matching assembly. Proof returns an independent check and
// its reservation. Bind transfers one group reference to the outgoing product.
type MultipartOutput struct {
	// BeginCheck fences all contributors against one publication. A sink supplies
	// the same aggregate publisher sampler for every member of its controller.
	BeginCheck func() func() bool
	Proof      func() (func() bool, *sipretention.Lease, error)
	Bind       func(*MultipartGroup)
}

type multipartProof struct {
	current func() bool
	lease   *sipretention.Lease
}

// MultipartGroup owns only the contributing requests' final-output proofs.
// Associated responses can depend on the group but cannot establish its text.
type MultipartGroup struct {
	mu         sync.Mutex
	refs       int
	capacity   int
	withdrawn  *atomic.Bool
	deadline   time.Time
	clock      *observationclock.Clock
	beginCheck func() func() bool
	proofs     []multipartProof
	lease      *sipretention.Lease
}

func (g *MultipartGroup) Current() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refs == 0 || g.withdrawn.Load() {
		return false
	}
	if g.clock != nil && !g.clock.Now().Before(g.deadline) {
		g.withdrawn.Store(true)
		return false
	}
	var unchanged func() bool
	if g.beginCheck != nil {
		unchanged = g.beginCheck()
	}
	for _, p := range g.proofs {
		if p.current != nil && !p.current() {
			g.withdrawn.Store(true)
			return false
		}
	}
	if unchanged != nil && !unchanged() || g.clock != nil && !g.clock.Now().Before(g.deadline) {
		g.withdrawn.Store(true)
	}
	return !g.withdrawn.Load()
}

// Retain transfers an extra reference to an independent custody owner. A
// withdrawn or fully released group cannot be revived. Account the maximum
// simultaneous references until the last owner releases the group.
func (g *MultipartGroup) Retain() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.clock != nil && !g.clock.Now().Before(g.deadline) {
		g.withdrawn.Store(true)
	}
	if g.refs == 0 || g.refs == math.MaxInt || g.withdrawn.Load() {
		return false
	}
	if g.refs == g.capacity {
		payload, metadata := g.lease.Costs()
		if !addCost(&metadata, sipretention.LeaseMetadataBytes) || g.lease.Resize(payload, metadata) != nil {
			return false
		}
		g.capacity++
	}
	g.refs++
	return true
}

// Release relinquishes a single queued product's reference.
func (g *MultipartGroup) Release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refs == 0 {
		return
	}
	g.refs--
	if g.refs == 0 {
		for _, p := range g.proofs {
			p.lease.Release()
		}
		g.proofs = nil
		g.beginCheck = nil
		g.clock = nil
		g.lease.Release()
		g.lease = nil
	}
}

func (c *Controller) bindMultipartOutput(decisions []*decision, count int) error {
	parts, outputs := 0, 0
	for _, d := range decisions {
		for _, e := range d.entries {
			if e.MultipartOutput != nil {
				if e.MultipartOutput.Bind == nil || isMultipartContributor(e) && e.MultipartOutput.Proof == nil {
					return errors.New("incomplete multipart output ownership")
				}
				outputs++
			}
			if isMultipartContributor(e) {
				parts++
			}
		}
	}
	if outputs == 0 || parts == 0 {
		return nil
	}
	if outputs != count {
		return errors.New("inconsistent multipart output ownership")
	}
	// Count is already bounded by the pending-message limit.
	metadata, ok := mulCost(uint64(parts), uint64(unsafe.Sizeof(multipartProof{})))
	if !ok || !addCost(&metadata, uint64(unsafe.Sizeof(MultipartGroup{}))+uint64(unsafe.Sizeof(atomic.Bool{}))) {
		return sipretention.ErrTooLarge
	}
	references, ok := mulCost(uint64(outputs)+1, sipretention.LeaseMetadataBytes)
	if outputs == math.MaxInt || !ok || !addCost(&metadata, references) {
		return sipretention.ErrTooLarge
	}
	lease, err := c.retention.TryReserve(0, metadata)
	if err != nil {
		return err
	}
	g := &MultipartGroup{refs: 1, capacity: outputs + 1, withdrawn: new(atomic.Bool), clock: c.observationClock, lease: lease, proofs: make([]multipartProof, 0, parts)}
	defer g.Release()
	for _, d := range decisions {
		for _, e := range d.entries {
			if !isMultipartContributor(e) {
				continue
			}
			current, lease, err := e.MultipartOutput.Proof()
			if err != nil {
				return err
			}
			g.proofs = append(g.proofs, multipartProof{current, lease})
			g.beginCheck = e.MultipartOutput.BeginCheck
			deadline := d.start.Add(c.config.Assembly.Lifetime)
			if len(g.proofs) == 1 || deadline.Before(g.deadline) {
				g.deadline = deadline
			}
			d.multipartWithdrawn = g.withdrawn
		}
	}
	g.refs += outputs
	for _, d := range decisions {
		for _, e := range d.entries {
			e.MultipartOutput.Bind(g)
		}
	}
	return nil
}

func isMultipartContributor(e queuedEntry) bool {
	m := e.Result.SMS
	return e.Result.Method == "MESSAGE" && m != nil && m.Status == sms.StatusDecoded && m.Concat != nil
}
