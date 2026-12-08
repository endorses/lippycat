package sipflow

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"unicode/utf8"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sms"
)

var ErrRetentionContract = errors.New("bounded SIP registry requires a preallocation retention contract")
var ErrRetainedInput = errors.New("bounded parsed SIP input requires its retention lease")

// RetentionCost measures owned payload arrays separately from active metadata.
// Allocator overhead and process RSS are outside this accounting contract.
type RetentionCost struct{ Payload, Metadata uint64 }

func (c *RetentionCost) Add(other RetentionCost) error {
	if other.Payload > math.MaxUint64-c.Payload || other.Metadata > math.MaxUint64-c.Metadata {
		return sipretention.ErrTooLarge
	}
	c.Payload += other.Payload
	c.Metadata += other.Metadata
	return nil
}

// RegistryRetention is a pure plan evaluated before selection/registry mutation.
// State survives observation only when its registry explicitly retains State.
type RegistryRetention struct{ Attachment, State RetentionCost }
type RegistryLeases struct{ Attachment, State *sipretention.Lease }
type RetainedSelectionStore interface {
	SelectionStore
	SelectionRetentionCost(string) (RetentionCost, error)
	MarkSelectedRetained(string, *sipretention.Lease) error
}

type RetainedRegistry interface {
	Registry
	RetentionPlan(pipeline.SIPResult) (RegistryRetention, error)
	ObserveRetained(pipeline.SIPResult, RegistryLeases) (RegistryObservation, error)
}

// RetainedResult owns independent references to shared SIP backing allocations.
// Releasing it invokes no registry or application callbacks.
type RetainedResult struct {
	mu            sync.Mutex
	owner         *sipretention.Owner
	leases        []*sipretention.Lease
	released      bool
	removePending func()
}

func (r *RetainedResult) Owner() *sipretention.Owner {
	if r == nil {
		return nil
	}
	return r.owner
}
func (r *RetainedResult) Release() { r.release(false) }

func (r *RetainedResult) release(pendingOnly bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.released || (pendingOnly && r.removePending == nil) {
		r.mu.Unlock()
		return
	}
	r.released = true
	leases, remove := r.leases, r.removePending
	r.leases = nil
	r.removePending = nil
	r.mu.Unlock()
	for _, lease := range leases {
		lease.Release()
	}
	if remove != nil {
		remove()
	}
}
func (r *RetainedResult) Retain() (*RetainedResult, error) {
	if r == nil {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released {
		return nil, sipretention.ErrReleased
	}
	descriptor, err := r.owner.TryReserve(0, uint64(unsafe.Sizeof(RetainedResult{}))+uint64(len(r.leases)+1)*uint64(unsafe.Sizeof((*sipretention.Lease)(nil))))
	if err != nil {
		return nil, err
	}
	leases := make([]*sipretention.Lease, 0, len(r.leases)+1)
	leases = append(leases, descriptor)
	for _, lease := range r.leases {
		next, retainErr := lease.Retain()
		if retainErr != nil {
			for _, held := range leases {
				held.Release()
			}
			return nil, retainErr
		}
		leases = append(leases, next)
	}
	return &RetainedResult{owner: r.owner, leases: leases}, nil
}

// Discard releases an analysis which will not be dispatched. It is idempotent
// across copied ProcessResult values and also used by final owner cleanup.
func (r ProcessResult) Discard()                         { r.retention.Release() }
func (r ProcessResult) Retain() (*RetainedResult, error) { return r.retention.Retain() }

func (o *Orchestrator) SetSIPRetention(owner *sipretention.Owner) error {
	if owner == nil {
		return fmt.Errorf("SIP retention owner is required")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return ErrClosed
	}
	if o.workStarted.Load() {
		return ErrStarted
	}
	o.cfg.SIPRetention = owner
	return nil
}

// SetSIPRetentionErrorHandler installs a nonblocking owner notification before
// message processing starts. It is invoked after orchestration locks release.
func (o *Orchestrator) SetSIPRetentionErrorHandler(callback func(error)) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return ErrClosed
	}
	if o.workStarted.Load() {
		return ErrStarted
	}
	o.cfg.OnSIPRetentionError = callback
	return nil
}

func (o *Orchestrator) retainedResult(leases []*sipretention.Lease) (*RetainedResult, error) {
	owner := o.cfg.SIPRetention
	if owner == nil {
		return nil, nil
	}
	retained := &RetainedResult{owner: owner, leases: leases}
	retained.removePending = func() { o.pendingMu.Lock(); delete(o.pending, retained); o.pendingMu.Unlock() }
	o.pendingMu.Lock()
	if o.pending == nil {
		o.pending = make(map[*RetainedResult]struct{})
	}
	o.pending[retained] = struct{}{}
	o.pendingMu.Unlock()
	return retained, nil
}

func reserveCost(owner *sipretention.Owner, cost RetentionCost) (*sipretention.Lease, error) {
	return owner.TryReserve(cost.Payload, cost.Metadata)
}
func retentionFailure(err error) ProcessResult {
	return ProcessResult{Stage: pipeline.Result{Outcome: pipeline.OutcomeDropped, DropReason: pipeline.DropBufferFull, Err: err}}
}

// ResultRetentionCost preflights independent result arrays and header entries.
// Parser string aliases remain charged by the retained parsed-input root.
func ResultRetentionCost(event sharedsip.Event, envelope *pipeline.PacketEnvelope) (RetentionCost, error) {
	cost := RetentionCost{Payload: uint64(len(event.Body)) + uint64(len(event.SDP)), Metadata: uint64(unsafe.Sizeof(pipeline.SIPResult{})) + uint64(len(event.Headers))*2*uint64(unsafe.Sizeof(""))}
	if event.ViaTopBranch != event.ViaBranch {
		cost.Metadata += uint64(len(event.ViaTopBranch))
	}
	if envelope != nil {
		cost.Metadata += uint64(len(envelope.MatchedFilterIDs)) * uint64(unsafe.Sizeof(""))
		cost.Metadata += uint64(unsafe.Sizeof(envelope.Source.NativeEncapsulationScope)) + uint64(envelope.Source.NativeEncapsulationScope.RetainedTextBytes())
	}
	mediaType, _, _ := strings.Cut(event.ContentType, ";")
	if event.Method == "MESSAGE" && strings.EqualFold(strings.TrimSpace(mediaType), "application/vnd.3gpp.sms") {
		// The SMS decoder enforces at most 140 user-data octets, 160 GSM7
		// septets and a 20-digit TP address. Builder growth and retained UDH
		// copies are bounded by twice these decoded extents. This covers partial
		// malformed/control results as well as successful SMS interpretations.
		cost.Payload += 2 * (160*utf8.UTFMax + 20*utf8.UTFMax + 140)
		cost.Metadata += uint64(unsafe.Sizeof(sms.Message{})) + uint64(unsafe.Sizeof(sms.Concatenation{}))
	}
	return cost, nil
}

// TakeRetention transfers the original result handle without quota admission.
// A concurrent Close only releases results still owned by the orchestrator.
func (r *ProcessResult) TakeRetention() *RetainedResult {
	if r == nil || r.retention == nil {
		return nil
	}
	retained := r.retention
	retained.mu.Lock()
	if retained.released {
		retained.mu.Unlock()
		r.retention = nil
		return nil
	}
	remove := retained.removePending
	retained.removePending = nil
	retained.mu.Unlock()
	if remove != nil {
		remove()
	}
	r.retention = nil
	return retained
}

// IsRetentionError identifies explicit resource refusal across adapter wrappers.
func IsRetentionError(err error) bool {
	return errors.Is(err, sipretention.ErrPayloadFull) || errors.Is(err, sipretention.ErrMetadataFull) || errors.Is(err, sipretention.ErrTooLarge) || errors.Is(err, sipretention.ErrClosed) || errors.Is(err, sipretention.ErrReleased) || errors.Is(err, ErrRetentionContract) || errors.Is(err, ErrRetainedInput)
}

func (o *Orchestrator) SIPRetentionOwner() *sipretention.Owner {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.cfg.SIPRetention
}

func (o *Orchestrator) ReportSIPRetentionError(err error) {
	if !IsRetentionError(err) {
		return
	}
	o.mu.RLock()
	callback, detached := o.cfg.OnSIPRetentionError, o.detached
	o.mu.RUnlock()
	if detached {
		o.recordDetachedFailure(err)
	}
	if callback != nil {
		callback(err)
	}
}

// WithRetention attaches an independent reference to a buffered result before
// dispatch. The caller keeps its borrowed bundle alive through this call.
func (r ProcessResult) WithRetention(borrowed *RetainedResult) (ProcessResult, error) {
	if r.retention != nil {
		return r, fmt.Errorf("SIP result already has retention ownership")
	}
	retained, err := borrowed.Retain()
	if err != nil {
		return r, err
	}
	r.retention = retained
	return r, nil
}
