package admission

import (
	"slices"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/sip"
)

// Store the consecutive observed path and its retired hops within one call
// lifetime. Two children of the same upstream Via keep separate outcomes.
const maxInviteHops = 8

type inviteHop struct {
	chain   sip.ViaChain
	branch  string
	final   uint16
	retired bool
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
		// A delayed success from a canceled hop cannot create an offer under
		// another tag after the pending path was bound to its replacement leg.
		for side, state := range call.derivations {
			if side.prack || side.sender != key.FromTag || side.initiator != key.FromTag || state.cseq != key.CSeq {
				continue
			}
			if index := state.inviteHopIndex(key); index >= 0 && state.inviteHops[index].final >= 300 {
				return side, state
			}
		}
	}
	if (key.ResponseCode != 0 && !ordinaryBodylessProgress(key)) || key.ToTag != "" || call.derivations[bound] != nil {
		return bound, nil
	}
	// An untagged repeat can refer to an initial offer already bound by a
	// response. Never choose between multiple bound dialogs.
	var offer *derivationState
	for side, state := range call.derivations {
		if side.prack || side.sender != key.FromTag || side.initiator != key.FromTag || !state.initialInvite || state.cseq != key.CSeq || len(state.inviteHops) == 0 {
			continue
		}
		if key.ResponseCode != 0 && state.inviteHopIndex(key) < 0 {
			continue
		}
		if offer != nil {
			return bound, nil
		}
		bound, offer = side, state
	}
	return bound, offer
}

func ordinaryBodylessProgress(key mediaadmission.DialogKey) bool {
	return key.ResponseCode > 100 && key.ResponseCode < 200 && key.DescriptorOnly && linkedInviteKey(key)
}

func (b *Bridge) linkedInviteCancel(call *selectedCall, key mediaadmission.DialogKey) bool {
	if key.CSeqMethod != "CANCEL" || key.ResponseCode != 0 || !key.DescriptorOnly {
		return false
	}
	// An exact CANCEL of a linked INVITE branch is provisional. The final
	// INVITE response can retire that early media without closing the owner.
	key.CSeqMethod = "INVITE"
	if !linkedInviteKey(key) {
		return false
	}
	_, offer := b.inviteOffer(call, key)
	return offer != nil && len(offer.inviteHops) > 1 && offer.inviteHopIndex(key) >= 0
}

func (b *Bridge) observeInviteHopRecord(call *selectedCall, record mediaadmission.MetadataRecord) (handled, usable, linkedAnswer bool) {
	key := record.Key
	if key.CSeqMethod != "INVITE" || !key.CSeqValid || key.HeaderConflict {
		return false, false, false
	}
	side, offer := b.inviteOffer(call, key)
	if offer == nil {
		return false, false, false
	}
	if key.ResponseCode == 0 {
		handled, usable := b.observeInviteHopOffer(call, side, offer, record)
		return handled, usable, false
	}
	if len(offer.inviteHops) < 2 {
		return false, false, false
	}
	index := offer.inviteHopIndex(key)
	if ordinaryBodylessProgress(key) && index >= 0 {
		// Ringing does not establish an answer or switch the offer's branch.
		return true, false, false
	}
	if key.ToTag == "" {
		return false, false, false
	}
	if index < 0 {
		call.contextLost = true
		return false, false, false
	}
	if offer.inviteHops[index].final >= 300 {
		return true, false, false
	}
	if key.Branch == offer.branch {
		return false, false, false // Keep exact provisional and reliable negotiation rules.
	}
	if !linkedInviteKey(key) {
		call.contextLost = true
		return false, false, false
	}
	if !sameInviteAnswerRole(key) || !record.Complete || offer.rejected || offer.conflict || !offer.complete || offer.missing {
		return false, false, false
	}
	response := call.derivations[derivationSide{key.ToTag, key.FromTag, key.FromTag, false}]
	if response != nil && response.cseq == key.CSeq {
		sameMedia := sameInviteAnswerMedia(response, key) && sameDerivationEndpoints(response.endpoints, record.Endpoints)
		if sameMedia && response.responseCode == key.ResponseCode && (key.ResponseCode < 200 || offer.accepted && response.accepted) {
			return true, true, false // A second exact response needs no media update.
		}
		// A complete final answer may repeat ordinary early SDP on another
		// observed hop. An earlier bare response contributes no media proof.
		if !ordinaryEarlyResponse(response) || key.ResponseCode < 200 || response.hasSDP && !sameMedia {
			return false, false, false
		}
		linkedAnswer = true
	}
	if offer.accepted || response != nil && response.cseq > key.CSeq {
		call.contextLost = true
		return true, false, false
	}
	// The first answer chooses its exact request branch for media derivation.
	// Other observed branches keep their own outcome and cannot report this 2xx.
	next := *offer
	next.branch = key.Branch
	if !b.putDerivation(call, side, &next) {
		return true, false, false
	}
	return false, false, linkedAnswer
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
	active := hops
	if firstRetired := slices.IndexFunc(hops, func(hop inviteHop) bool { return hop.retired }); firstRetired >= 0 {
		active = hops[:firstRetired]
	}
	hop := inviteHop{chain: key.ViaChain, branch: strings.Clone(key.Branch)}
	next := *offer
	next.inviteHops = make([]inviteHop, 0, len(hops)+1)
	switch {
	case active[0].final < 300 && key.ViaChain.Tail == active[0].chain.Full:
		next.inviteHops = append(next.inviteHops, hop)
		next.inviteHops = append(next.inviteHops, hops...)
	case active[len(active)-1].chain.Tail == key.ViaChain.Full:
		next.inviteHops = append(next.inviteHops, active...)
		next.inviteHops = append(next.inviteHops, hop)
		next.inviteHops = append(next.inviteHops, hops[len(active):]...)
	default:
		return b.replaceCanceledInviteHop(call, side, offer, active, hop, key)
	}
	return true, b.putDerivation(call, side, &next)
}

// A new downstream branch may share a pending ancestor only after every hop
// on the displaced prefix was observed returning 487. Retain the old branch
// identities within the same budget so delayed successes cannot supply SDP.
func (b *Bridge) replaceCanceledInviteHop(call *selectedCall, side derivationSide, offer *derivationState, active []inviteHop, hop inviteHop, key mediaadmission.DialogKey) (bool, bool) {
	if !offer.initialInvite || offer.accepted || key.ToTag != "" {
		return false, false
	}
	ancestor := slices.IndexFunc(active, func(h inviteHop) bool { return h.chain.Full == hop.chain.Tail && h.final == 0 })
	if ancestor < 1 || slices.ContainsFunc(active[:ancestor], func(h inviteHop) bool { return h.final != 487 }) {
		return false, false
	}
	next := *offer
	next.branch = active[ancestor].branch
	next.inviteHops = append(make([]inviteHop, 0, len(offer.inviteHops)+1), hop)
	next.inviteHops = append(next.inviteHops, active[ancestor:]...)
	next.inviteHops = append(next.inviteHops, offer.inviteHops[len(active):]...)
	for _, canceled := range active[:ancestor] {
		canceled.retired = true
		next.inviteHops = append(next.inviteHops, canceled)
	}
	if side.peer != "" {
		// The replacement leg will establish its own early dialog tag.
		early := derivationSide{side.sender, "", side.initiator, false}
		if call.derivations[early] != nil {
			return false, false
		}
		return true, b.moveDerivation(call, side, early, &next)
	}
	return true, b.putDerivation(call, side, &next)
}

func sameInviteAnswerRole(key mediaadmission.DialogKey) bool {
	return key.ResponseCode > 100 && key.ResponseCode < 300 && !key.DescriptorOnly
}

func sameInviteAnswerMedia(response *derivationState, key mediaadmission.DialogKey) bool {
	return response.method == "INVITE" && response.cseq == key.CSeq && response.hasSDP && response.complete && !response.missing &&
		!response.reliable && !response.rejected && !response.conflict && response.digest == key.SDPDigest
}

func ordinaryEarlyResponse(response *derivationState) bool {
	return response.method == "INVITE" && response.responseCode > 100 && response.responseCode < 200 && response.complete &&
		!response.missing && !response.reliable && !response.rejected && !response.conflict && !response.accepted
}

// recordLinkedInviteAnswer returns true when existing derivation must not
// consume the result, either because it is an identical secondary answer or
// because the linked path supplied insufficient evidence.
func (b *Bridge) recordLinkedInviteAnswer(call *selectedCall, key mediaadmission.DialogKey) bool {
	if key.CSeqMethod != "INVITE" {
		return false
	}
	side, offer := b.inviteOffer(call, key)
	if offer == nil {
		return false
	}
	index := offer.inviteHopIndex(key)
	if len(offer.inviteHops) > 1 && ordinaryBodylessProgress(key) && index >= 0 {
		return true
	}
	if key.ToTag == "" {
		return false
	}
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
	response := call.derivations[derivationSide{key.ToTag, key.FromTag, key.FromTag, false}]
	if !sameInviteAnswerRole(key) || response == nil || response.responseCode != key.ResponseCode || !sameInviteAnswerMedia(response, key) ||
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
	index := offer.inviteHopIndex(key)
	if index < 0 || !linkedInviteKey(key) {
		call.contextLost = true
		return true
	}
	if !b.setInviteHopFinal(call, side, offer, index, key.ResponseCode) {
		return true
	}
	if key.ResponseCode != 487 || !key.DescriptorOnly || !offer.initialInvite || !offer.complete || offer.conflict || offer.missing {
		call.contextLost = true
		return true
	}
	// An exact cancellation of one hop leaves other independent outcomes
	// usable. Do not retain provisional media from the canceled hop as proof.
	responseSide := derivationSide{side.peer, side.sender, side.initiator, false}
	if response := call.derivations[responseSide]; response != nil && response.cseq == key.CSeq && response.branch == key.Branch {
		if !ordinaryEarlyResponse(response) {
			call.contextLost = true
			return true
		}
		call.repairRetire = append(call.repairRetire, response.endpoints...)
		b.removeDerivation(call, responseSide)
	}
	offer = call.derivations[side]
	if !offer.rejected && !slices.ContainsFunc(offer.inviteHops, func(h inviteHop) bool { return h.final < 300 }) {
		next := *offer
		next.rejected = true
		b.putDerivation(call, side, &next)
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
