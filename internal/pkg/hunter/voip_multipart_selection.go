//go:build hunter || all

package hunter

import (
	"math"
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip"
)

// CheckMultipartSMSOutput selects ordinary packet custody. Signed interception
// and native event publication have their own authority and handoff boundaries.
func (h *Hunter) CheckMultipartSMSOutput() bool {
	return h.applicationFilter != nil && !h.usingVoIPEventSink() && h.config.supportsPhysicalCustodyAuthority() && h.config.MediaAdmission == nil
}

func (h *Hunter) BeginMultipartSMSCheck() func() bool {
	filter := h.applicationFilter
	if filter == nil {
		return func() bool { return false }
	}
	generation := filter.FragmentPolicyGeneration()
	return func() bool { return generation == filter.FragmentPolicyGeneration() }
}

// FreezeMultipartSMSProof returns a check that retains only immutable filter
// identities. It can run under the producer batching lock and after disk replay.
func (h *Hunter) FreezeMultipartSMSProof(e *pipeline.PacketEnvelope, all bool, owner *sipretention.Owner) (func() bool, *sipretention.Lease, error) {
	if e == nil || e.HasCaptureEvidence() || e.RADIUS != nil {
		return nil, nil, voip.ErrDetachedPacketSelectionRejected
	}
	base := e.LocalSelection
	if base != nil && (base.RemoteSignalling != nil || base.RemoteMedia != ([32]byte{}) || base.LearnedBindings != ([32]byte{}) || base.LearnedMediaProof || len(base.RADIUSDirect) != 0 || len(base.RADIUSInherited) != 0) {
		return nil, nil, voip.ErrDetachedPacketSelectionRejected
	}
	filter := h.applicationFilter
	if all && h.signallingSelectionToken != ([32]byte{}) {
		// This immutable source policy selects the SIP message independently
		// of ordinary application filters.
		lease, err := owner.TryReserve(0, uint64(unsafe.Sizeof(h.signallingSelectionToken)))
		if err != nil {
			return nil, nil, err
		}
		source := &h.signallingSelectionToken
		issued := *source
		return func() bool { return *source == issued }, lease, nil
	}
	if filter == nil || base == nil || len(base.Direct) == 0 && len(base.Owners) == 0 {
		return nil, nil, voip.ErrDetachedPacketSelectionRejected
	}
	// The SMS admission callback checks the original direct match, or the
	// original inherited owners when the message had no direct match. An
	// incidental call association cannot rescue a withdrawn direct match.
	owners := base.Owners
	if len(base.Direct) != 0 {
		owners = nil
	}
	size, err := packetGroupedBaseBudget(len(owners), math.MaxInt, int(unsafe.Sizeof(pipeline.LocalSelectionProof{})))
	if err != nil {
		return nil, nil, sipretention.ErrTooLarge
	}
	charge := func(set pipeline.SelectionTokenSet) bool {
		for id := range set {
			if !chargeHTTPSelection(&size, math.MaxInt, httpProofEntryBytes, len(id)) {
				return false
			}
		}
		return true
	}
	if !charge(base.Direct) {
		return nil, nil, sipretention.ErrTooLarge
	}
	for _, set := range owners {
		if !charge(set) {
			return nil, nil, sipretention.ErrTooLarge
		}
	}
	lease, err := owner.TryReserve(0, uint64(size))
	if err != nil {
		return nil, nil, err
	}
	detach := func(set pipeline.SelectionTokenSet) pipeline.SelectionTokenSet {
		if len(set) == 0 {
			return nil
		}
		copy := make(pipeline.SelectionTokenSet, len(set))
		for id, token := range set {
			copy[strings.Clone(id)] = token
		}
		return copy
	}
	proof := &pipeline.LocalSelectionProof{Direct: detach(base.Direct), Owners: make([]pipeline.SelectionTokenSet, len(owners))}
	for i, set := range owners {
		proof.Owners[i] = detach(set)
	}
	current := func() bool {
		ok, _, _ := filter.CurrentLocalSelection(proof)
		return ok
	}
	return current, lease, nil
}
