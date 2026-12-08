package processor

import (
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
)

// SourceAdapter wraps a Processor to implement the source.VoIPProcessor interface.
// This allows the Processor to be used with LocalSource in tap mode.
type SourceAdapter struct {
	scoped        *scopedSource
	mediaObserver interface {
		RecordAttributedMedia(string, callregistry.Lifetime)
	}
	proc *Processor
}

// NewSourceAdapter creates a new adapter for use with LocalSource.
func NewSourceAdapter(proc *Processor) *SourceAdapter {
	return &SourceAdapter{proc: proc}
}

// SourceProcessResult implements the source.VoIPResult interface.
// It wraps the processor's ProcessResult for use with LocalSource.
type SourceProcessResult struct {
	localSIPSelected  bool
	retention         *sipflow.RetainedResult
	afterProcess      func()
	callRejected      bool
	callRetired       bool
	callSignalingOnly bool

	isVoIP          bool
	callID          string
	correlationKey  string
	lifetime        callregistry.Lifetime
	callIDs         []string
	mediaResolution callregistry.MediaResolution
	metadata        *data.PacketMetadata
	filterEvaluated bool
	filterMatched   bool
	filterIDs       []string
}

// Release ends native-source ownership after normalization or refusal.
func (r *SourceProcessResult) Release() {
	if r != nil {
		if complete := r.TakeAfterProcess(); complete != nil {
			complete()
		}
		r.retention.Release()
	}
}

// TakeAfterProcess transfers ordered completion to the processed batch. If a
// packet is dropped before handoff, Release settles its pending transition.
func (r *SourceProcessResult) TakeAfterProcess() func() {
	complete := r.afterProcess
	r.afterProcess = nil
	return complete
}

func (r *SourceProcessResult) CallLifecycleVerdict() (rejected, retired bool) {
	return r.callRejected, r.callRetired
}
func (r *SourceProcessResult) CallLifecycleSignalingOnly() bool {
	return r.callSignalingOnly
}

func (r *SourceProcessResult) RetentionOwner() *sipretention.Owner {
	if r == nil || r.retention == nil {
		return nil
	}
	return r.retention.Owner()
}

// GetMediaResolution returns the explicit authoritative RTP ownership result.
// Consumers must not infer ownership from an empty or non-empty Call-ID.
func (r *SourceProcessResult) GetMediaResolution() callregistry.MediaResolution {
	return r.mediaResolution
}

// IsVoIPPacket implements source.VoIPResult.
func (r *SourceProcessResult) IsVoIPPacket() bool {
	return r.isVoIP
}

// GetCallID implements source.VoIPResult.
func (r *SourceProcessResult) GetCallID() string {
	return r.callID
}

func (r *SourceProcessResult) GetCorrelationKey() string { return r.correlationKey }

func (r *SourceProcessResult) GetCallLifetime() callregistry.Lifetime { return r.lifetime }

// GetCallIDs returns every call associated with the packet. The returned slice
// is a copy so callers cannot mutate processor-owned result state.
func (r *SourceProcessResult) GetCallIDs() []string {
	return append([]string(nil), r.callIDs...)
}

// GetMetadata implements source.VoIPResult.
func (r *SourceProcessResult) GetMetadata() *data.PacketMetadata {
	return r.metadata
}

// FilterVerdict reports whether the application filter was already evaluated for
// this packet and, if so, the verdict and any matched filter IDs.
func (r *SourceProcessResult) FilterVerdict() (evaluated, matched bool, ids []string) {
	return r.filterEvaluated, r.filterMatched, r.filterIDs
}

// Process implements the source.VoIPProcessor interface.
// It returns a result that implements source.VoIPResult.
func (a *SourceAdapter) Process(packet gopacket.Packet) *SourceProcessResult {
	if a.scoped != nil {
		return nil
	} // A scoped adapter requires capture provenance.
	return adaptSourceResult(a.proc.Process(packet))
}

// ProcessPacketInfo retains interface identity through SIP metadata observation.
func (a *SourceAdapter) ProcessPacketInfo(info capture.PacketInfo) *SourceProcessResult {
	return a.processPacketInfo(info, true)
}

// ProcessPacketInfoForOutput defers terminal retirement until source output
// has settled. Immediate-state callers use ProcessPacketInfo instead.
func (a *SourceAdapter) ProcessPacketInfoForOutput(info capture.PacketInfo) *SourceProcessResult {
	return a.processPacketInfo(info, false)
}

func (a *SourceAdapter) processPacketInfo(info capture.PacketInfo, completeTerminal bool) *SourceProcessResult {
	if a.scoped != nil {
		child := a.scoped.child(info.Interface)
		if child == nil {
			return nil
		}
		return child.processPacketInfo(info, completeTerminal)
	}
	return adaptSourceResult(a.proc.processPacketInfo(info, completeTerminal))
}

func adaptSourceResult(result *ProcessResult) *SourceProcessResult {
	if result == nil {
		return nil
	}

	retention := result.retention
	result.retention = nil
	return &SourceProcessResult{
		retention:         retention,
		afterProcess:      result.afterProcess,
		callRejected:      result.callRejected,
		callRetired:       result.callRetired,
		callSignalingOnly: result.callSignalingOnly,
		localSIPSelected:  result.LocalSIPSelected,
		isVoIP:            result.IsVoIP,
		callID:            result.CallID,
		correlationKey:    result.CorrelationKey,
		lifetime:          result.CallLifetime,
		callIDs:           result.CallIDs,
		mediaResolution:   result.MediaResolution,
		metadata:          result.Metadata,
		filterEvaluated:   result.FilterEvaluated,
		filterMatched:     result.FilterMatched,
		filterIDs:         result.FilterIDs,
	}
}

// Close releases resources held by the underlying processor.
func (a *SourceAdapter) Close() {
	if a.scoped != nil {
		a.scoped.close()
		return
	}
	a.proc.Close()
}

// ActiveCalls returns information about currently tracked calls.
func (a *SourceAdapter) ActiveCalls() []CallInfo {
	if a.scoped != nil {
		var calls []CallInfo
		for _, child := range a.scoped.children {
			calls = append(calls, child.ActiveCalls()...)
		}
		return calls
	}
	return a.proc.ActiveCalls()
}

// AddLifecycleObserver subscribes an observer to future call lifecycle events.
func (a *SourceAdapter) AddLifecycleObserver(observer callregistry.LifecycleObserver) {
	if a == nil || a.scoped != nil || a.proc == nil {
		return
	}
	a.proc.AddLifecycleObserver(observer)
}

// SetCompletionHandler delegates terminal cleanup to a shared processor
// lifecycle coordinator.
func (a *SourceAdapter) SetCompletionHandler(handler func(callregistry.Call, callregistry.EndReason)) {
	if a == nil || a.scoped != nil || a.proc == nil {
		return
	}
	a.proc.SetCompletionHandler(handler)
}

// SetLiveCompletionHandler lets a native single-child tap notify the output
// owner while retiring media at its own inclusive observation deadline.
// A multi-domain adapter already installs each child's completion handler.
func (a *SourceAdapter) SetLiveCompletionHandler(grace time.Duration, handler func(callregistry.Call, callregistry.EndReason)) {
	a.setScopedCompletionHandler(grace, handler)
}

// SetCheckedFileCompletion installs replay-time cleanup for a single native
// tap owner. Scoped adapters already install each child's cleanup.
func (a *SourceAdapter) SetCheckedFileCompletion(grace time.Duration) {
	if a.CheckedFileCorrelationEnabled() {
		a.setScopedCompletionHandler(grace, nil)
	}
}

func (a *SourceAdapter) setScopedCompletionHandler(grace time.Duration, handler func(callregistry.Call, callregistry.EndReason)) {
	if a == nil || a.scoped != nil || a.proc == nil {
		return
	}
	p := a.proc
	p.config.CompletionGrace = grace
	p.nativeCompletionHandler = handler
	p.SetCompletionHandler(func(call callregistry.Call, reason callregistry.EndReason) {
		if handler != nil {
			handler(call, reason)
		}
		if reason == callregistry.EndEvicted || reason == callregistry.EndShutdown {
			p.FinalizeCallScopeLifetime(call.CallID, call.CorrelationKey, call.Lifetime)
			return
		}
		p.scheduleScopedCompletion(p.callKey(call.CallID, call.CorrelationKey), call.Lifetime, reason, grace)
	})
}

// LivePortLifetime snapshots the call generation visible to a newly scheduled
// central output decision. Physical live correlation keys include the domain.
func (a *SourceAdapter) LivePortLifetime(callID, scope string) callregistry.Lifetime {
	if a.scoped != nil {
		for _, child := range a.scoped.children {
			if life := child.LivePortLifetime(callID, scope); life.Session != 0 {
				return life
			}
		}
	} else if call, ok := a.proc.CallScope(callID, scope); ok {
		return call.Lifetime
	}
	return callregistry.Lifetime{}
}

// CleanupLivePortLifetime ignores a later incarnation with the same visible ID.
func (a *SourceAdapter) CleanupLivePortLifetime(callID, scope string, lifetime callregistry.Lifetime) {
	if lifetime.Session == 0 {
		return
	}
	if a.scoped != nil {
		for _, child := range a.scoped.children {
			child.CleanupLivePortLifetime(callID, scope, lifetime)
		}
		return
	}
	a.proc.FinalizeCallScopeLifetime(callID, scope, lifetime)
}

// CleanupCallPorts removes all port-to-callID mappings for a given callID.
// This should be called when a call ends to prevent port collisions with new calls.
func (a *SourceAdapter) CleanupCallPorts(callID string) {
	if a.scoped != nil {
		return
	} // An unscoped output event cannot retire a local domain.
	a.proc.FinalizeCallCleanup(callID)
}

func (r *SourceProcessResult) LocalSIPSelected() bool { return r != nil && r.localSIPSelected }
