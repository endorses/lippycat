package processor

import (
	"encoding/binary"
	"fmt"
	"math"

	"github.com/endorses/lippycat/internal/pkg/sipretention"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
)

func (p *Processor) correlationKey(envelope *pipeline.PacketEnvelope) (string, error) {
	if !p.correlationIsolationEnabled() {
		return "", nil
	}
	if envelope != nil && envelope.Source.Kind == pipeline.SourceLiveCapture {
		if !p.config.LiveCorrelationIsolation {
			return "", nil
		}
		local := &pipeline.PacketEnvelope{Source: envelope.Source}
		local.Source.NativeCallDomain, local.Source.NativeCallDomainKnown = p.fileCorrelationDomain, p.fileCorrelationDomainKnown
		return captureadapter.LiveCorrelationKey(local)
	}
	if !p.config.FileCorrelationIsolation {
		return "", nil
	}
	return NativeFileAssociationKey(envelope, p.fileCorrelationDomain, p.fileCorrelationDomainKnown, p.config.CheckedFileCorrelationIsolation)
}
func (p *Processor) callKey(callID, scope string) string {
	if !p.correlationIsolationEnabled() {
		return callID
	}
	return NativeCallKey(callID, scope)
}
func privateScopeKey(kind, scope, value string) string {
	key := []byte("lc/native/v1/" + kind + "\x00")
	key = binary.BigEndian.AppendUint64(key, uint64(len(scope)))
	key = append(key, scope...)
	key = binary.BigEndian.AppendUint64(key, uint64(len(value)))
	key = append(key, value...)
	return string(key)
}
func (p *Processor) endpointKey(endpoint, scope string) string {
	if endpoint == "" || !p.correlationIsolationEnabled() {
		return endpoint
	}
	return privateScopeKey("endpoint", scope, endpoint)
}
func (p *Processor) selectionKey(result pipeline.SIPResult) (string, error) {
	scope, err := p.correlationKey(result.Packet)
	if err != nil {
		return "", err
	}
	return p.callKey(result.CallID, scope), nil
}

// CallScope returns one original Call-ID in its immutable physical namespace.
func (p *Processor) CallScope(callID, scope string) (callregistry.Call, bool) {
	return p.callKeySnapshot(p.callKey(callID, scope))
}

// CompleteCallScopeLifetime completes only the selected physical call incarnation.
func (p *Processor) CompleteCallScopeLifetime(callID, scope string, lifetime callregistry.Lifetime) {
	p.completeCall(p.callKey(callID, scope), lifetime)
}

// FinalizeCallScopeLifetime removes only the selected physical call incarnation.
func (p *Processor) FinalizeCallScopeLifetime(callID, scope string, lifetime callregistry.Lifetime) {
	p.finalizeCallKeyLifetime(p.callKey(callID, scope), lifetime)
}

// CleanupCallPortsScope retires one physical call without touching a sibling.
func (p *Processor) CleanupCallPortsScope(callID, scope string) {
	p.removeCall(p.callKey(callID, scope), callregistry.EndCompleted)
}

func (a *SourceAdapter) correlationChild(iface string) *SourceAdapter {
	if a == nil {
		return nil
	}
	if a.scoped != nil {
		return a.scoped.child(iface)
	}
	return a
}

// FilterCacheKeyForScopeLifetime looks up the exact physical call incarnation.
func (a *SourceAdapter) FilterCacheKeyForScopeLifetime(callID, iface, scope string, lifetime callregistry.Lifetime) string {
	return a.filterCacheKeyForScopeLifetime(callID, iface, scope, lifetime, false)
}

// CurrentSignallingCacheKey excludes expired or completed call selection while
// its existing registry entry awaits asynchronous finalization.
func (a *SourceAdapter) CurrentSignallingCacheKey(callID, iface, scope string, lifetime callregistry.Lifetime) string {
	return a.filterCacheKeyForScopeLifetime(callID, iface, scope, lifetime, true)
}

func (a *SourceAdapter) filterCacheKeyForScopeLifetime(callID, iface, scope string, lifetime callregistry.Lifetime, requireCurrent bool) string {
	child := a.correlationChild(iface)
	if child == nil || child.proc == nil {
		return ""
	}
	if scope != "" && !child.proc.correlationIsolationEnabled() {
		return ""
	}
	p := child.proc
	key := p.callKey(callID, scope)
	p.mu.RLock()
	defer p.mu.RUnlock()
	state := p.calls[key]
	if state == nil || state.info.Lifetime != lifetime || state.completionExpired(p.config.ObservationClock) || requireCurrent && !p.localCallCurrentLocked(key, state) {
		return ""
	}
	if a.scoped == nil && !child.proc.correlationIsolationEnabled() {
		return callID
	}
	domain := mediaadmission.DomainID(0)
	if a.scoped != nil {
		domain = a.scoped.config.DomainForInterface(iface)
	}
	return scopedCacheKey(domain, state.info)
}

// RecordAttributedPacketScope preserves the physical owner through media callbacks.
func (a *SourceAdapter) RecordAttributedPacketScope(callID, iface, scope string, lifetime callregistry.Lifetime, frame []byte) {
	child := a.correlationChild(iface)
	if child == nil || child.proc == nil {
		return
	}
	call, ok := child.proc.CallScope(callID, scope)
	if !ok || call.Lifetime != lifetime {
		return
	}
	if observer, ok := child.mediaObserver.(interface {
		RecordAttributedPacketScope(string, string, callregistry.Lifetime, []byte)
	}); ok {
		observer.RecordAttributedPacketScope(callID, scope, lifetime, frame)
		return
	}
	if scope == "" {
		child.RecordAttributedPacket(callID, iface, lifetime, frame)
	}
}

// RecordAttributedMediaScope preserves the physical owner through media callbacks.
func (a *SourceAdapter) RecordAttributedMediaScope(callID, iface, scope string, lifetime callregistry.Lifetime) {
	child := a.correlationChild(iface)
	if child == nil || child.proc == nil {
		return
	}
	call, ok := child.proc.CallScope(callID, scope)
	if !ok || call.Lifetime != lifetime {
		return
	}
	if observer, ok := child.mediaObserver.(interface {
		RecordAttributedMediaScope(string, string, callregistry.Lifetime)
	}); ok {
		observer.RecordAttributedMediaScope(callID, scope, lifetime)
		return
	}
	if scope == "" {
		child.RecordAttributedMedia(callID, iface, lifetime)
	}
}

// CleanupCallPortsScope never allows an unscoped completion to retire a sibling.
func (a *SourceAdapter) CleanupCallPortsScope(callID, scope string) {
	if a == nil {
		return
	}
	if a.scoped != nil {
		for _, child := range a.scoped.children {
			child.CleanupCallPortsScope(callID, scope)
		}
		return
	}
	if a.proc != nil {
		a.proc.CleanupCallPortsScope(callID, scope)
	}
}

// NativeCallKey is a collision-free private key; it never replaces SIP metadata.
func NativeCallKey(callID, scope string) string { return privateScopeKey("call", scope, callID) }

// NativeCorrelationKey preserves known and unavailable file facts without inventing an epoch.
func NativeCorrelationKey(envelope *pipeline.PacketEnvelope) (string, error) {
	if envelope == nil {
		return "", fmt.Errorf("file correlation requires packet provenance")
	}
	if envelope.Source.Kind != pipeline.SourcePCAPReplay {
		return captureadapter.LiveCorrelationKey(envelope)
	}
	scope := envelope.Source.ObservationScope
	if scope.InputFile() == "" {
		facts := scope.Facts()
		facts.InputFile = envelope.Source.InputFile
		if provenance := envelope.Source.PacketProvenance; provenance != nil {
			if facts.InputFile == "" {
				facts.InputFile = provenance.SourcePath
			}
			facts.FileArgumentIndex, facts.FileArgumentIndexKnown = provenance.SourceIndex, true
			if provenance.Context.Format == offline.CaptureFormatPCAPNG {
				facts.FileSectionID, facts.FileSectionIDKnown = provenance.Context.SectionID, true
				facts.FileInterfaceID, facts.FileInterfaceIDKnown = provenance.Context.InterfaceID, true
			}
		}
		var err error
		scope, err = observationscope.New(facts)
		if err != nil {
			return "", err
		}
	}
	return observationscope.FileCorrelationKey(scope)
}

// NativeFileAssociationKey qualifies a tap's private SIP/media ownership.
// The physical output key and public Call-ID keep their existing contract.
func NativeFileAssociationKey(envelope *pipeline.PacketEnvelope, domain uint32, domainKnown, checkedPath bool) (string, error) {
	physical, err := NativeCorrelationKey(envelope)
	if err != nil || physical == "" {
		return physical, err
	}
	if domainKnown {
		physical, err = observationscope.FileCorrelationDomainKey(physical, domain)
		if err != nil {
			return "", err
		}
	}
	if !checkedPath {
		return physical, nil
	}
	prefix := envelope.Source.NativeEncapsulationScope
	if prefix.Available() {
		if err := captureadapter.ValidateNativeEncapsulationScope(prefix); err != nil {
			return "", fmt.Errorf("tap file encapsulation: %w", err)
		}
	}
	// Unavailable paths still share their former physical equivalence. Give
	// them a private namespace so a grouped output closure cannot end them.
	local := binary.BigEndian.AppendUint32([]byte("tap-file-association-v1\x00"), uint32(len(physical)))
	local = append(local, physical...)
	local = append(local, prefix.LocalKey()...)
	return string(local), nil
}

// CorrelationKeyForPacketInfo resolves the same private identity used by native SIP/RTP processing.
func (a *SourceAdapter) CorrelationKeyForPacketInfo(info capture.PacketInfo) (string, error) {
	child := a.correlationChild(info.Interface)
	if child == nil || child.proc == nil {
		return "", fmt.Errorf("native VoIP observation domain unavailable")
	}
	if !child.proc.correlationIsolationEnabled() {
		return "", nil
	}
	kind := pipeline.SourceLiveCapture
	if capture.ExpiryClockDomain(info) == clockdomain.Replay {
		kind = pipeline.SourcePCAPReplay
	}
	return child.proc.correlationKey(captureadapter.FromPacketInfo(info, kind))
}

// callKeyRetentionBytes covers independently retained call identifiers and the
// private namespace repeated in each possible endpoint key. The reservation
// belongs to the call lifetime, so replacing SDP metadata cannot release it.
func (p *Processor) callKeyRetentionBytes(rawID, scope, key string) (uint64, error) {
	cost := uint64(len(rawID)) + uint64(len(scope)) + uint64(len(key))
	if p.correlationIsolationEnabled() {
		extent := uint64(len(p.endpointKey("x", scope)) - 1)
		count := uint64(p.config.MaxEndpointsPerCall)
		if extent != 0 && count > (math.MaxUint64-cost)/extent {
			return 0, sipretention.ErrTooLarge
		}
		cost += count * extent
	}
	return cost, nil
}

// FileCorrelationDomainForInterface reports the configured native domain only;
// captured physical domain facts are independent and remain unchanged.
func (a *SourceAdapter) FileCorrelationDomainForInterface(iface string) (uint32, bool) {
	child := a.correlationChild(iface)
	if child == nil || child.proc == nil || !child.proc.correlationIsolationEnabled() {
		return 0, false
	}
	return child.proc.fileCorrelationDomain, child.proc.fileCorrelationDomainKnown
}

func (p *Processor) correlationIsolationEnabled() bool {
	return p.config.FileCorrelationIsolation || p.config.LiveCorrelationIsolation
}

// LiveCorrelationIsolationEnabled reports startup-bound local live ownership.
func (a *SourceAdapter) LiveCorrelationIsolationEnabled() bool {
	if a == nil {
		return false
	}
	if a.scoped != nil {
		for _, child := range a.scoped.children {
			if child.LiveCorrelationIsolationEnabled() {
				return true
			}
		}
		return false
	}
	return a.proc != nil && a.proc.config.LiveCorrelationIsolation
}

// CheckedFileCorrelationEnabled identifies a tap that retires private file
// associations independently of its grouped output lifecycle.
func (a *SourceAdapter) CheckedFileCorrelationEnabled() bool {
	if a == nil {
		return false
	}
	if a.scoped != nil {
		for _, child := range a.scoped.children {
			if child.CheckedFileCorrelationEnabled() {
				return true
			}
		}
		return false
	}
	return a.proc != nil && a.proc.config.FileCorrelationIsolation && a.proc.config.CheckedFileCorrelationIsolation
}

// NativeEndpointKey encodes a local processor endpoint in its call namespace.
func NativeEndpointKey(endpoint, scope string) string {
	return privateScopeKey("endpoint", scope, endpoint)
}

// NativeKeyValue accepts only the complete expected private key representation.
// kind is one of the closed local call/endpoint codecs, never a wire selector.
func NativeKeyValue(key, scope, kind string) (string, bool) {
	if kind != "call" && kind != "endpoint" {
		return "", false
	}
	prefix := "lc/native/v1/" + kind + "\x00"
	if len(key) < len(prefix) || key[:len(prefix)] != prefix {
		return "", false
	}
	rest := key[len(prefix):]
	if len(rest) < 8 {
		return "", false
	}
	size := binary.BigEndian.Uint64([]byte(rest[:8]))
	rest = rest[8:]
	if size > uint64(len(rest)) || rest[:size] != scope {
		return "", false
	}
	rest = rest[size:]
	if len(rest) < 8 {
		return "", false
	}
	size = binary.BigEndian.Uint64([]byte(rest[:8]))
	rest = rest[8:]
	if size != uint64(len(rest)) {
		return "", false
	}
	return rest, true
}

// SourceCorrelationKey derives the same immutable local owner used by packet admission.
func (p *Processor) SourceCorrelationKey(source pipeline.SourceProvenance) (string, error) {
	return p.correlationKey(&pipeline.PacketEnvelope{Source: source})
}
