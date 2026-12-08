package admission

import (
	"slices"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/sip"
)

// Store only the consecutive path observed in this call lifetime. Keeping the
// path ordered means two children of the same upstream Via are never aliases.
const maxInviteHops = 8

type inviteHop struct {
	chain  sip.ViaChain
	branch string
	final  uint16
}

func linkedInviteKey(key mediaadmission.DialogKey) bool {
	return key.CSeqMethod == "INVITE" && key.CSeqValid && !key.HeaderConflict && !key.ReliableEvidence &&
		!key.ReliableResponse && key.ViaChain.Full != [32]byte{}
}

func (s *derivationState) inviteHopIndex(key mediaadmission.DialogKey) int {
	return slices.IndexFunc(s.inviteHops, func(hop inviteHop) bool {
		return hop.branch == key.Branch && hop.chain == key.ViaChain
	})
}

func (b *Bridge) inviteOffer(call *selectedCall, key mediaadmission.DialogKey) (derivationSide, *derivationState) {
	bound := derivationSide{key.FromTag, key.ToTag, key.FromTag, false}
	if state := call.derivations[bound]; state != nil && state.cseq == key.CSeq && len(state.inviteHops) > 0 {
		return bound, state
	}
	if key.ResponseCode != 0 && key.ToTag != "" && call.derivations[bound] == nil {
		early := derivationSide{key.FromTag, "", key.FromTag, false}
		if state := call.derivations[early]; state != nil && state.cseq == key.CSeq && len(state.inviteHops) > 0 {
			return early, state
		}
	}
	if key.ResponseCode != 0 || key.ToTag != "" || call.derivations[bound] != nil {
		return bound, nil
	}
	// An untagged repeat can refer to an initial offer already bound by a
	// response. Never choose between multiple bound dialogs.
	var offer *derivationState
	for side, state := range call.derivations {
		if side.prack || side.sender != key.FromTag || side.initiator != key.FromTag || !state.initialInvite || state.cseq != key.CSeq || len(state.inviteHops) == 0 {
			continue
		}
		if offer != nil {
			return bound, nil
		}
		bound, offer = side, state
	}
	return bound, offer
}

func (b *Bridge) observeInviteHopRecord(call *selectedCall, record mediaadmission.MetadataRecord) (handled, usable bool) {
	key := record.Key
	if key.CSeqMethod != "INVITE" || !key.CSeqValid || key.HeaderConflict {
		return false, false
	}
	side, offer := b.inviteOffer(call, key)
	if offer == nil {
		return false, false
	}
	if key.ResponseCode == 0 {
		return b.observeInviteHopOffer(call, side, offer, record)
	}
	if len(offer.inviteHops) < 2 || key.ToTag == "" {
		return false, false
	}
	index := offer.inviteHopIndex(key)
	if index < 0 {
		call.contextLost = true
		return false, false
	}
	if offer.inviteHops[index].final >= 300 {
		return true, false
	}
	if key.Branch == offer.branch {
		return false, false // Keep exact provisional and reliable negotiation rules.
	}
	if !linkedInviteKey(key) {
		call.contextLost = true
		return false, false
	}
	if key.ResponseCode > 100 && key.ResponseCode < 200 && key.DescriptorOnly {
		return true, false // No SDP changes or reliable linkage to publish.
	}
	if !sameInviteAnswerRole(key) || !record.Complete || offer.rejected || offer.conflict || !offer.complete || offer.missing {
		return false, false
	}
	response := call.derivations[derivationSide{key.ToTag, key.FromTag, key.FromTag, false}]
	if response != nil && response.cseq == key.CSeq &&
		(!sameInviteAnswer(response, key) || !sameDerivationEndpoints(response.endpoints, record.Endpoints)) {
		return false, false
	}
	if response != nil && response.cseq == key.CSeq {
		if key.ResponseCode < 200 || offer.accepted && response.accepted {
			return true, true // A second exact response needs no media update.
		}
		call.contextLost = true
		return true, false
	}
	if offer.accepted || response != nil && response.cseq > key.CSeq {
		call.contextLost = true
		return true, false
	}
	// The first answer chooses its exact request branch for media derivation.
	// Other observed branches keep their own outcome and cannot report this 2xx.
	next := *offer
	next.branch = key.Branch
	if !b.putDerivation(call, side, &next) {
		return true, false
	}
	return false, false
}

func (b *Bridge) observeInviteHopOffer(call *selectedCall, side derivationSide, offer *derivationState, record mediaadmission.MetadataRecord) (bool, bool) {
	key := record.Key
	if key.Branch == offer.branch && len(offer.inviteHops) == 1 {
		if key.ViaChain.Full != [32]byte{} && key.ViaChain != offer.inviteHops[0].chain {
			call.contextLost = true
			return true, false
		}
		return false, false
	}
	if !linkedInviteKey(key) || key.DescriptorOnly || !record.Complete || !offer.complete || offer.rejected || offer.missing ||
		!offer.hasSDP || offer.digest != key.SDPDigest || !sameDerivationEndpoints(offer.endpoints, record.Endpoints) {
		// Keep the ordinary incomplete-derivation path. It can publish
		// independently safe endpoints and recover on a later negotiation.
		return false, false
	}
	if index := offer.inviteHopIndex(key); index >= 0 {
		return true, offer.inviteHops[index].final < 300
	}
	hops := offer.inviteHops
	if len(hops) >= maxInviteHops || slices.ContainsFunc(hops, func(hop inviteHop) bool { return hop.branch == key.Branch }) {
		call.contextLost = true
		return true, false
	}
	hop := inviteHop{chain: key.ViaChain, branch: strings.Clone(key.Branch)}
	var nextHops []inviteHop
	switch {
	case key.ViaChain.Tail == hops[0].chain.Full:
		nextHops = append(make([]inviteHop, 0, len(hops)+1), hop)
		nextHops = append(nextHops, hops...)
	case hops[len(hops)-1].chain.Tail == key.ViaChain.Full:
		nextHops = append(make([]inviteHop, 0, len(hops)+1), hops...)
		nextHops = append(nextHops, hop)
	default:
		return false, false
	}
	next := *offer
	next.inviteHops = nextHops
	return true, b.putDerivation(call, side, &next)
}

func sameInviteAnswerRole(key mediaadmission.DialogKey) bool {
	return key.ResponseCode > 100 && key.ResponseCode < 300 && !key.DescriptorOnly
}

func sameInviteAnswer(response *derivationState, key mediaadmission.DialogKey) bool {
	return response.method == "INVITE" && response.cseq == key.CSeq && response.responseCode == key.ResponseCode &&
		response.hasSDP && response.complete && !response.missing && !response.reliable && !response.rejected && response.digest == key.SDPDigest
}

// recordLinkedInviteAnswer returns true when existing derivation must not
// consume the result, either because it is an identical secondary answer or
// because the linked path supplied insufficient evidence.
func (b *Bridge) recordLinkedInviteAnswer(call *selectedCall, key mediaadmission.DialogKey) bool {
	if key.CSeqMethod != "INVITE" {
		return false
	}
	side, offer := b.inviteOffer(call, key)
	if offer == nil || key.ToTag == "" {
		return false
	}
	index := offer.inviteHopIndex(key)
	if len(offer.inviteHops) == 1 {
		// A later request observation may extend this path. Keep the final
		// already observed on its first branch without changing exact matching.
		if index == 0 && key.ResponseCode >= 200 && key.Branch == offer.branch {
			b.setInviteHopFinal(call, side, offer, index, key.ResponseCode)
		}
		return false
	}
	if index < 0 || offer.inviteHops[index].final >= 300 {
		call.contextLost = true
		return true
	}
	if key.Branch == offer.branch {
		return key.ResponseCode >= 200 && !b.setInviteHopFinal(call, side, offer, index, key.ResponseCode)
	}
	if !linkedInviteKey(key) {
		call.contextLost = true
		return true
	}
	if key.ResponseCode < 200 && key.DescriptorOnly {
		return true
	}
	response := call.derivations[derivationSide{key.ToTag, key.FromTag, key.FromTag, false}]
	if !sameInviteAnswerRole(key) || response == nil || !sameInviteAnswer(response, key) ||
		key.ResponseCode >= 200 && (!offer.accepted || !response.accepted) {
		call.contextLost = true
		return true
	}
	if key.ResponseCode >= 200 {
		b.setInviteHopFinal(call, side, offer, index, key.ResponseCode)
	}
	return true
}

func (b *Bridge) recordLinkedInviteFailure(call *selectedCall, key mediaadmission.DialogKey) bool {
	if key.CSeqMethod != "INVITE" {
		return false
	}
	side, offer := b.inviteOffer(call, key)
	if offer == nil || len(offer.inviteHops) < 2 {
		return false
	}
	// A failure is an exact branch outcome, not a second media derivation.
	// Keep already proved media while applying fallback to the uncertain path.
	call.contextLost = true
	if index := offer.inviteHopIndex(key); linkedInviteKey(key) && index >= 0 {
		b.setInviteHopFinal(call, side, offer, index, key.ResponseCode)
	}
	return true
}

func (b *Bridge) setInviteHopFinal(call *selectedCall, side derivationSide, offer *derivationState, index, status int) bool {
	final := offer.inviteHops[index].final
	if final != 0 {
		if int(final) != status {
			call.contextLost = true
		}
		return int(final) == status
	}
	next := *offer
	next.inviteHops = slices.Clone(offer.inviteHops)
	next.inviteHops[index].final = uint16(status)
	return b.putDerivation(call, side, &next)
}
