//go:build processor || tap || all

package processor

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// A finite tap shares its bounded call owners with remote live inputs. Scope all
// keys in that composition, including live inputs, so raw Call-IDs cannot forge
// another capture's internal identity. Public packets retain their wire IDs.
func (p *Processor) rawCallScope(batch *source.PacketBatch) string {
	if batch.CallAnalysisOwner != "" {
		return batch.CallAnalysisOwner
	}
	local, ok := p.packetSource.(*source.LocalSource)
	if !ok {
		if p.preparedCallScopes.Load() && !p.preparedLegacyLiveKeys.Load() {
			return "live"
		}
		return ""
	}
	if !local.IsFiniteReplay() {
		if p.preparedCallScopes.Load() {
			return "live"
		}
		if native := local.GetVoIPProcessor(); native != nil && native.LiveCorrelationIsolationEnabled() {
			return "live"
		}
		return ""
	}
	if batch.HistoricalReplay && batch.SourceID == local.SourceID() {
		return "replay/" + batch.CaptureEpoch
	}
	return "live"
}

// Preserve established live keys while fencing wire Call-IDs that could
// otherwise impersonate internal replay or delivery keys.
func (p *Processor) scopeLegacyLiveCallKey(scope, callID string) string {
	if scope == "" && p.preparedLegacyLiveKeys.Load() && needsLegacyLiveCallKeyEscape(callID) {
		return "live"
	}
	return scope
}

func (p *Processor) callPacketScope(batch *source.PacketBatch, index int) (string, string, error) {
	parent := p.rawCallScope(batch)
	if parent == "live" {
		if local, ok := p.packetSource.(*source.LocalSource); ok && !local.IsFiniteReplay() && !batch.HistoricalReplay && batch.SourceID == local.SourceID() {
			if native := local.GetVoIPProcessor(); native != nil && native.LiveCorrelationIsolationEnabled() {
				key, err := captureadapter.LiveCorrelationKey(batch.Envelopes[index])
				if err != nil {
					return "", "", err
				}
				if key != "" {
					scope, err := liveCallScopeFromKey(key)
					return scope, voip.NativeLiveCallClockOwner, err
				}
			}
		}
	}
	if batch.CallAnalysisOwner != "" {
		if batch.Envelopes[index].Source.PacketProvenance == nil {
			return "live", "", nil
		}
		child, err := fileCallScope(parent, batch.Envelopes[index].Source.ObservationScope)
		return child, parent, err
	}
	if strings.HasPrefix(parent, "replay/") {
		if batch.Envelopes[index].Source.PacketProvenance != nil {
			key, err := observationscope.FileCorrelationKey(batch.Envelopes[index].Source.ObservationScope)
			if err != nil {
				return "", "", err
			}
			if origin := batch.Envelopes[index].Source; origin.Kind == pipeline.SourcePCAPReplay && origin.NativeCallDomainKnown {
				key, err = observationscope.FileCorrelationDomainKey(key, origin.NativeCallDomain)
				if err != nil {
					return "", "", err
				}
			}
			child, err := fileCallScopeFromKey(parent, key)
			return child, parent, err
		}
		return parent, parent, nil
	}
	return parent, "", nil
}

func (p *Processor) prepareCallPacketScopes(batch *source.PacketBatch) ([]string, []string, error) {
	namespaces, owners := make([]string, len(batch.Envelopes)), make([]string, len(batch.Envelopes))
	nativeClockBound := false
	for i := range batch.Envelopes {
		var err error
		namespaces[i], owners[i], err = p.callPacketScope(batch, i)
		if err != nil {
			return nil, nil, fmt.Errorf("file call namespace %d: %w", i, err)
		}
		if owners[i] == voip.NativeLiveCallClockOwner {
			if !nativeClockBound {
				local, ok := p.packetSource.(*source.LocalSource)
				if !ok || !p.bindNativeCallClock(local) {
					return nil, nil, fmt.Errorf("native call clock %d unavailable or replaced", i)
				}
				nativeClockBound = true
			}
		} else if owners[i] != "" {
			if p.callAggregator != nil && !p.callAggregator.BeginCaptureAnalysis(owners[i]) {
				return nil, nil, fmt.Errorf("file call clock %d has no capacity", i)
			}
			if p.callCorrelator != nil {
				p.callCorrelator.BeginCaptureAnalysis(owners[i])
			}
		}
	}
	return namespaces, owners, nil
}

func scopedCallPacket(packet *data.CapturedPacket, scope string) *data.CapturedPacket {
	if scope == "" || packet == nil || packet.Metadata == nil || packet.Metadata.Sip == nil || packet.Metadata.Sip.CallId == "" {
		return packet
	}
	// Borrow every immutable batch-owned field, including future protobuf fields,
	// without copying generated synchronization state or cloning raw payloads.
	// Only metadata is owned here because analysis changes its SIP call key.
	result := &data.CapturedPacket{}
	input, output := packet.ProtoReflect(), result.ProtoReflect()
	input.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		output.Set(field, value)
		return true
	})
	output.SetUnknown(input.GetUnknown())
	result.Metadata = proto.Clone(packet.Metadata).(*data.PacketMetadata)
	result.Metadata.Sip.CallId = scopedCallKey(scope, packet.Metadata.Sip.CallId)
	return result
}

// A tap has one installed live observation clock even when SIP calls have
// different routing domains, capture epochs or encapsulation namespaces.
func (p *Processor) bindNativeCallClock(local *source.LocalSource) bool {
	clock := local.ObservationClock()
	if clock == nil || clock.Replay() {
		return false
	}
	if p.callAggregator != nil && !p.callAggregator.BindNativeLiveClock(clock) {
		return false
	}
	if p.callCorrelator != nil && !p.callCorrelator.bindNativeLiveClock(clock) {
		return false
	}
	if p.sessionOutputManager != nil {
		if monitor, ok := p.sessionOutputManager.monitor.(*CallCompletionMonitor); ok {
			monitor.nativeLiveClock.CompareAndSwap(nil, clock)
			return monitor.nativeLiveClock.Load() == clock
		}
	}
	return true
}

type replayCallObserver struct {
	p     *Processor
	local *source.LocalSource
}

func (o replayCallObserver) OnCallStarted(call callregistry.Call) {
	o.p.sessionOutputManager.OnCallStarted(call)
}
func (o replayCallObserver) OnCallEnded(call callregistry.Call, reason callregistry.EndReason) {
	parent := "live"
	var nativeLifetime *callregistry.Lifetime
	if o.local.IsFiniteReplay() {
		parent = "replay/" + o.local.CurrentCaptureEpoch()
	}
	if call.CorrelationKey != "" {
		var child string
		var err error
		if captureadapter.ValidLiveCorrelationKey(call.CorrelationKey) {
			child, err = liveCallScopeFromKey(call.CorrelationKey)
			if !o.local.IsFiniteReplay() {
				if !o.p.bindNativeCallClock(o.local) {
					logger.Error("Native call completion clock unavailable or replaced")
					return
				}
				lifetime := call.Lifetime
				nativeLifetime = &lifetime
			}
		} else {
			child, err = fileCallScopeFromKey(parent, call.CorrelationKey)
		}
		if err != nil {
			logger.Error("Resolve native call completion scope", "operation", "finalize_native_file_call", "call_id", call.CallID, "error", err)
			return
		}
		parent = child
	}
	call.CallID = scopedCallKey(parent, call.CallID)
	o.p.sessionOutputManager.scheduleCallEnd(call, reason, nativeLifetime)
}

type replayCallPortCleaner struct{ local *source.LocalSource }

func (c replayCallPortCleaner) livePortLifetime(key string) *callregistry.Lifetime {
	scope, original, ok := splitScopedCallKey(key)
	physical, live := splitLiveCallScope(scope)
	if !ok || !live {
		return nil
	}
	var lifetime callregistry.Lifetime
	if native := c.local.GetVoIPProcessor(); native != nil && native.LiveCorrelationIsolationEnabled() {
		lifetime = native.LivePortLifetime(original, physical)
	}
	return &lifetime
}

func (c replayCallPortCleaner) cleanupLivePortLifetime(key string, lifetime callregistry.Lifetime) {
	scope, original, ok := splitScopedCallKey(key)
	physical, live := splitLiveCallScope(scope)
	if !ok || !live {
		return
	}
	if native := c.local.GetVoIPProcessor(); native != nil && native.LiveCorrelationIsolationEnabled() {
		native.CleanupLivePortLifetime(original, physical, lifetime)
	}
}

func (c replayCallPortCleaner) CleanupCallPorts(key string) {
	scope, original, ok := splitScopedCallKey(key)
	// Old-pass timer finalization must never remove a reused current-pass tuple.
	if !ok {
		return
	}
	if key, live := splitLiveCallScope(scope); live {
		if native := c.local.GetVoIPProcessor(); native != nil && native.LiveCorrelationIsolationEnabled() {
			native.CleanupCallPortsScope(original, key)
		}
		return
	}
	if scope == "live" {
		if native := c.local.GetVoIPProcessor(); native != nil && native.LiveCorrelationIsolationEnabled() {
			native.CleanupCallPortsScope(original, "")
		}
		return
	}
	if callScopeOwner(scope) != "replay/"+c.local.CurrentCaptureEpoch() {
		return
	}
	if _, key, child := splitFileCallScopeKey(scope); child {
		c.local.GetVoIPProcessor().CleanupCallPortsScope(original, key)
		return
	}
	c.local.CleanupCallPorts(original)
}
