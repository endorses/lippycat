package voip

import (
	"fmt"
	"strings"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket/layers"
)

func trackerStateRetentionCost(method string) sipflow.RetentionCost {
	return sipflow.RetentionCost{Metadata: uint64(len(method)) + uint64(unsafe.Sizeof(time.Time{})) + uint64(unsafe.Sizeof((*sipretention.Lease)(nil)))}
}

// SIPRetentionPlan is evaluated before copying the method or publishing call
// state. Call keys have a separate, immutable call-lifetime admission claim.
func (ct *CallTracker) SIPRetentionPlan(result pipeline.SIPResult) (sipflow.RetentionCost, error) {
	return trackerStateRetentionCost(result.Method), nil
}

// ObserveRetainedSIP retains its borrowed state claim before registry mutation.
// Buffer state can share the same claim with an independently retained handle.
func (ct *CallTracker) ObserveRetainedSIP(result pipeline.SIPResult, borrowed *sipretention.Lease) error {
	held, err := borrowed.Retain()
	if err != nil {
		return err
	}
	return ct.ObserveOwnedSIP(result, held)
}

// ObserveOwnedSIP consumes a precreated state handle on both success and error.
// Composite registries reserve every consumer handle before their first mutation.
func (ct *CallTracker) ObserveOwnedSIP(result pipeline.SIPResult, held *sipretention.Lease) error {
	defer func() { held.Release() }()
	owner := ct.sipRetentionOwner()
	if owner != nil {
		if held == nil || held.Owner() != owner {
			return sipflow.ErrRetainedInput
		}
		payload, metadata := held.Costs()
		cost := trackerStateRetentionCost(result.Method)
		if payload < cost.Payload || metadata < cost.Metadata {
			return sipflow.ErrRetainedInput
		}
	}
	method := strings.Clone(result.Method)
	linkType := layers.LinkTypeEthernet
	if result.Packet != nil && result.Packet.LinkType != 0 {
		linkType = result.Packet.LinkType
	}
	call, err := ct.GetOrCreateCallCheckedAt(result.CallID, linkType, result.Timestamp)
	if err != nil {
		return err
	}
	transferred := held
	held = nil
	if !call.setCallInfoStateOwnedAt(method, transferred, result.Timestamp) {
		return fmt.Errorf("call lifetime retired before retained SIP state update: %w", ErrShuttingDown)
	}
	return nil
}

func (ct *CallTracker) reportSIPRetentionError(err error) {
	ct.mu.RLock()
	callback := ct.config.OnSIPRetentionError
	ct.mu.RUnlock()
	if sipflow.IsRetentionError(err) && callback != nil {
		callback(err)
	}
}

func (ct *CallTracker) releaseCallSIPRetention(call *CallInfo) {
	if call == nil {
		return
	}
	ct.mu.Lock()
	key, state := call.keyRetention, call.stateRetention
	call.keyRetention, call.stateRetention = nil, nil
	ct.mu.Unlock()
	key.Release()
	state.Release()
}

// SetSIPRetention binds a factory-created owner before tracker admission starts.
// Production compositions normally provide it in the immutable Config snapshot.
func (ct *CallTracker) SetSIPRetention(owner *sipretention.Owner) error {
	if owner == nil {
		return fmt.Errorf("SIP retention owner is required")
	}
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.config.SIPRetention == owner {
		return nil
	}
	if ct.config.SIPRetention != nil || ct.sipWorkStarted || len(ct.callMap) != 0 || ct.shuttingDown.Load() != 0 {
		return fmt.Errorf("SIP retention owner must be configured before call tracking starts")
	}
	ct.config.SIPRetention = owner
	return nil
}

func (ct *CallTracker) sipRetentionOwner() *sipretention.Owner {
	ct.mu.RLock()
	defer ct.mu.RUnlock()
	return ct.config.SIPRetention
}

func (ct *CallTracker) SetSIPRetentionErrorHandler(callback func(error)) error {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.sipWorkStarted || ct.shuttingDown.Load() != 0 {
		return fmt.Errorf("SIP retention error handler must be configured before call tracking starts")
	}
	ct.config.OnSIPRetentionError = callback
	return nil
}
