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
	withdrawn  atomic.Bool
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
	ok, _ := g.retain(1)
	return ok
}

// retainCurrent reuses the originally admitted contributors. A transient quota
// failure drops only this dependent and does not invalidate the keyword match.
func (g *MultipartGroup) retainCurrent(count int) (bool, error) {
	if !g.Current() {
		return false, nil
	}
	return g.retain(count)
}

func (g *MultipartGroup) retain(count int) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.clock != nil && !g.clock.Now().Before(g.deadline) {
		g.withdrawn.Store(true)
	}
	if g.refs == 0 || g.withdrawn.Load() {
		return false, nil
	}
	if count < 0 || count > math.MaxInt-g.refs {
		return false, sipretention.ErrTooLarge
	}
	next := g.refs + count
	if next > g.capacity {
		payload, metadata := g.lease.Costs()
		bytes, ok := mulCost(uint64(next-g.capacity), sipretention.LeaseMetadataBytes)
		if !ok || !addCost(&metadata, bytes) {
			return false, sipretention.ErrTooLarge
		}
		if err := g.lease.Resize(payload, metadata); err != nil {
			return false, err
		}
		g.capacity = next
	}
	g.refs = next
	return true, nil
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

var errMissingMultipartOutput = errors.New("incomplete multipart output ownership")

// A completed transaction holds one cache reference, independently of any
// products already in the consumer or on disk. A matching later control or
// retransmitted segment uses this same proof and the group's original deadline.
func (c *Controller) bindDecisionOutputs(decisions []*decision, count int, assembly *sms.AssemblyInfo) (bool, error) {
	var cached *MultipartGroup
	fresh := 0
	for _, d := range decisions {
		if d.multipartGroup == nil {
			fresh++
			continue
		}
		if cached != nil && cached != d.multipartGroup {
			return false, nil
		}
		cached = d.multipartGroup
	}
	if cached == nil {
		if assembly != nil && assembly.Status == sms.AssemblyComplete {
			if err := c.bindMultipartOutput(decisions, count); err != nil {
				return false, err
			}
		}
		return true, nil
	}
	for _, d := range decisions {
		for _, e := range d.entries {
			if e.MultipartOutput == nil || e.MultipartOutput.Bind == nil {
				return false, errMissingMultipartOutput
			}
		}
	}
	if count > math.MaxInt-fresh {
		return false, sipretention.ErrTooLarge
	}
	ok, err := cached.retainCurrent(count + fresh)
	if !ok {
		return false, err
	}
	for _, d := range decisions {
		if d.multipartGroup == nil {
			d.multipartGroup = cached
		}
		for _, e := range d.entries {
			e.MultipartOutput.Bind(cached)
		}
	}
	return true, nil
}

func (c *Controller) bindMultipartOutput(decisions []*decision, count int) error {
	parts, outputs := 0, 0
	for _, d := range decisions {
		for _, e := range d.entries {
			if e.MultipartOutput != nil {
				if e.MultipartOutput.Bind == nil || isMultipartContributor(e) && e.MultipartOutput.Proof == nil {
					return errMissingMultipartOutput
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
	if !ok || !addCost(&metadata, uint64(unsafe.Sizeof(MultipartGroup{}))) {
		return sipretention.ErrTooLarge
	}
	if outputs >= math.MaxInt-len(decisions) {
		return sipretention.ErrTooLarge
	}
	capacity := outputs + len(decisions) + 1
	references, ok := mulCost(uint64(capacity), sipretention.LeaseMetadataBytes)
	if !ok || !addCost(&metadata, references) {
		return sipretention.ErrTooLarge
	}
	lease, err := c.retention.TryReserve(0, metadata)
	if err != nil {
		return err
	}
	g := &MultipartGroup{refs: 1, capacity: capacity, clock: c.observationClock, lease: lease, proofs: make([]multipartProof, 0, parts)}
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
			d.multipartContributor = true
		}
	}
	g.refs = capacity
	for _, d := range decisions {
		d.multipartGroup = g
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
