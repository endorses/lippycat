//go:build hunter || all

package voip

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
)

// PacketForwarderWithLocalSelection retains value-only original predicate
// evidence through best-effort queues after callbacks have released resources.
type PacketForwarderWithLocalSelection interface {
	ForwardPacketInfoWithLocalSelection(capture.PacketInfo, *data.PacketMetadata, []string, []string, []byte, func() bool, *pipeline.LocalSelectionProof) error
}

// PacketForwarderWithSelectionChecks separates preacceptance analysis association
// from continuing capture/remote authorization. Legacy adapters conservatively
// retain the conjunction at every existing selection check.
type PacketForwarderWithSelectionChecks interface {
	ForwardPacketInfoWithSelectionChecks(capture.PacketInfo, *data.PacketMetadata, []string, []string, []byte, func() bool, func() bool, *pipeline.LocalSelectionProof) error
}

// ErrDetachedPacketSelectionRejected denotes withdrawn capture-time authority.
var ErrDetachedPacketSelectionRejected = errors.New("detached VoIP packet selection rejected")

// PacketForwarderWithSelectionChecksContext is called outside native and policy
// locks by the ordered finite file owner. The context identifies its raw holder.
type PacketForwarderWithSelectionChecksContext interface {
	ForwardPacketInfoWithSelectionChecksContext(context.Context, capture.PacketInfo, *data.PacketMetadata, []string, []string, []byte, func() bool, func() bool, *pipeline.LocalSelectionProof, func()) error
}

func forwardPacketInfoWithSelectionChecksContext(ctx context.Context, forwarder PacketForwarder, info capture.PacketInfo, metadata *data.PacketMetadata, direct, inherited []string, signedProof []byte, association, authority func() bool, local *pipeline.LocalSelectionProof, release func()) error {
	if typed, ok := forwarder.(PacketForwarderWithSelectionChecksContext); ok {
		checks := &pipeline.PacketEnvelope{LocalSelection: local.Clone()}
		checks.SetCaptureSelectionChecks(association, authority)
		return typed.ForwardPacketInfoWithSelectionChecksContext(ctx, info, metadata, append([]string(nil), direct...), append([]string(nil), inherited...), append([]byte(nil), signedProof...), checks.CurrentCaptureAssociation, checks.CurrentCaptureSelection, checks.LocalSelection, release)
	}
	if release != nil {
		defer release()
	}
	return forwardPacketInfoWithSelectionChecks(forwarder, info, metadata, direct, inherited, signedProof, association, authority, local)
}

func forwardPacketInfoWithSelectionChecks(forwarder PacketForwarder, info capture.PacketInfo, metadata *data.PacketMetadata, direct, inherited []string, signedProof []byte, association, authority func() bool, local *pipeline.LocalSelectionProof) error {
	checks := &pipeline.PacketEnvelope{LocalSelection: local.Clone()}
	checks.SetCaptureSelectionChecks(association, authority)
	if typed, ok := forwarder.(PacketForwarderWithSelectionChecks); ok {
		return typed.ForwardPacketInfoWithSelectionChecks(info, metadata, append([]string(nil), direct...), append([]string(nil), inherited...), append([]byte(nil), signedProof...), checks.CurrentCaptureAssociation, checks.CurrentCaptureSelection, checks.LocalSelection)
	}
	current := authority
	if association != nil {
		current = func() bool { return association() && (authority == nil || authority()) }
	}
	return forwardPacketInfoWithLocalSelection(forwarder, info, metadata, direct, inherited, signedProof, current, local)
}

type localSignallingSelectionProvider interface {
	LocalSignallingSelectionProof() *pipeline.LocalSelectionProof
}

type packetLevelSelectionProofMatcher interface {
	MatchPacketLevelWithSelectionProof(gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof)
}

func forwardPacketInfoWithLocalSelection(forwarder PacketForwarder, info capture.PacketInfo, metadata *data.PacketMetadata, direct, inherited []string, signedProof []byte, current func() bool, local *pipeline.LocalSelectionProof) error {
	if typed, ok := forwarder.(PacketForwarderWithLocalSelection); ok {
		return typed.ForwardPacketInfoWithLocalSelection(info, metadata, append([]string(nil), direct...), append([]string(nil), inherited...), append([]byte(nil), signedProof...), current, local.Clone())
	}
	return forwardPacketInfoWithCaptureSelectionProof(forwarder, info, metadata, direct, inherited, signedProof, current)
}

// frozenSelectionProof copies evidence already recorded by the original call
// selector. It never converts current filter IDs into fresh lifetime tokens.
func (bm *BufferManager) frozenSelectionProof(callID string) capturepolicy.FilterSelectionProof {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	if bm.retiredCallOwnerLocked(callID) {
		return nil
	}
	return capturepolicy.MergeProofs(nil, bm.selectionProofs[callID])
}

func freezeHunterLocalSelection(env *pipeline.PacketEnvelope, buffer *BufferManager, callID string, direct capturepolicy.FilterSelectionProof) {
	local := &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(direct)}
	if env.LocalSelection != nil {
		local.SourcePolicy = env.LocalSelection.SourcePolicy
		local.RemoteSignalling = env.LocalSelection.RemoteSignalling
	}
	if buffer != nil {
		inherited := buffer.frozenSelectionProof(callID)
		if len(inherited) > 0 {
			local.Owners = []pipeline.SelectionTokenSet{pipeline.SelectionTokenSet(inherited)}
		}
	}
	if len(local.Direct) == 0 && len(local.Owners) == 0 && local.SourcePolicy == ([32]byte{}) && local.RemoteSignalling == nil {
		env.LocalSelection = nil
		return
	}
	env.LocalSelection = local.Clone()
}

// A direct match survives a change of endpoint owner. Snapshot any call
// attribution and its inherited evidence against the original resolution.
func (bm *BufferManager) directMediaSelection(resolution callregistry.MediaResolution, source, destination string, direct capturepolicy.FilterSelectionProof) (string, []string, *pipeline.LocalSelectionProof) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.expireLocked()
	var local *pipeline.LocalSelectionProof
	if len(direct) != 0 {
		local = &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(capturepolicy.MergeProofs(nil, direct))}
	}
	if !bm.currentResolutionLocked(resolution, source, destination) {
		return "", nil, local
	}
	id := mediaResolutionKey(resolution)
	if !bm.matchedValidLocked(id) {
		return resolution.CallID, nil, local
	}
	if inherited := bm.selectionProofs[id]; len(inherited) != 0 {
		if local == nil {
			local = &pipeline.LocalSelectionProof{}
		}
		local.Owners = []pipeline.SelectionTokenSet{pipeline.SelectionTokenSet(capturepolicy.MergeProofs(nil, inherited))}
	}
	return resolution.CallID, bm.currentFilterIDsLocked(id), local
}

// freezeRemoteSignalling retains only the original resolver receipt scalars.
// Parser buffers and current replacement associations cannot supply authority.
func freezeRemoteSignalling(env *pipeline.PacketEnvelope, receipt remoteSignallingReceipt) {
	if env.LocalSelection == nil {
		env.LocalSelection = &pipeline.LocalSelectionProof{}
	}
	event, association := receipt.event, receipt.proof
	env.LocalSelection.RemoteSignalling = &pipeline.RemoteSignallingSelection{
		CallID: event.CallID, FromTag: event.FromTag, ToTag: event.ToTag,
		Method: event.Method, CSeqMethod: event.CSeqMethod, CSeqNumber: event.CSeqNumber,
		Session: association.Lifetime.Session, Generation: association.Lifetime.Generation,
		SelectionRevision: association.SelectionRevision, CapturePolicyRevision: association.CapturePolicyRevision,
		ProcessorID: association.ProcessorID, ControlGeneration: association.ControlGeneration,
		ProofDigest: sha256.Sum256(association.CaptureSelectionProof), RuleLifetime: association.MediaSelectionToken, InheritedFilterIDs: association.InheritedFilterIDs,
	}
	env.LocalSelection = env.LocalSelection.Clone()
}
