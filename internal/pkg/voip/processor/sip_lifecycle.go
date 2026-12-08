package processor

import (
	"crypto/sha256"
	"strings"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sip/dialog"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

const (
	maxNativeInviteAttempts = 8
	maxNativeDialogs        = 32
)

func nativeDialogMessage(event sharedsip.Event) dialog.Message {
	return dialog.Message{Method: event.Method, CSeqMethod: event.CSeqMethod, CSeq: event.CSeqNumber,
		Branch: event.ViaBranch, FromTag: event.FromTag, ToTag: event.ToTag, Status: uint32(event.ResponseCode)}
}

func nativeSIPEvent(result pipeline.SIPResult) sharedsip.Event {
	return sharedsip.Event{CallID: result.CallID, Method: result.Method, CSeqMethod: result.CSeqMethod,
		CSeqNumber: result.CSeqNumber, ViaBranch: result.ViaBranch, FromTag: result.FromTag, ToTag: result.ToTag,
		ResponseCode: result.ResponseCode, Headers: result.Headers, SDP: result.SDP, ReliableHeaderEvidence: result.ReliableHeaderEvidence,
		DuplicateReliableHeaders: result.DuplicateReliableHeaders}
}

func transactionEvidence(event sharedsip.Event) bool {
	return event.FromTag != "" && event.ViaBranch != "" && event.CSeqNumber != 0 && event.CSeqMethod != "" &&
		(event.ResponseCode != 0 || event.Method == event.CSeqMethod) && !event.ReliableHeaderEvidence.Conflicts.CSeq &&
		(!event.DuplicateReliableHeaders.CSeq || event.ReliableHeaderEvidence.CSeqValid)
}

func lifecycleSIP(event sharedsip.Event) bool {
	switch event.CSeqMethod {
	case "INVITE", "BYE", "CANCEL":
		return true
	}
	return event.Method == "INVITE" || event.Method == "BYE" || event.Method == "CANCEL"
}

func (s *callState) matchesLocalDialog(event sharedsip.Event) bool {
	if s == nil {
		return false
	}
	message := nativeDialogMessage(event)
	return s.dialog.HasDialog(message) || s.dialog.HasEarlyDialog(message) || s.dialog.MatchesInvite(message) || s.dialog.MatchesFailureACK(message) ||
		transactionEvidence(event) && s.dialog.AllowsRejectedRetry(message, maxNativeInviteAttempts) ||
		event.Method == "INVITE" && event.ToTag == "" && s.dialog.HasInitialFromTag(event.FromTag) ||
		compatibleLocalDialog(s.metadata, event)
}

// First-observed terminal messages with transaction evidence are signaling
// observations only. Only an initial attempt can establish dialog ownership.
func nativeSIPNeedsOwner(event sharedsip.Event) bool {
	return event.CSeqMethod == "CANCEL" || event.Method == "CANCEL" || transactionEvidence(event) && lifecycleSIP(event) &&
		(event.Method != "INVITE" || event.ResponseCode != 0)
}

type nativeSIPDecision struct {
	change          dialog.Change
	state           string
	stateless       bool
	retired         bool
	signalingOnly   bool
	releaseMedia    bool
	uncertaintyOnly bool
	observeSDP      bool
	observeMetadata bool
	updateState     bool
	legacyComplete  bool
	complete        func()
}

func (p *Processor) directContinuationAllowed(event sharedsip.Event, envelope *pipeline.PacketEnvelope) bool {
	if p.config.LocalSIPSelector.Configured() && !p.config.LocalSIPSelector.MatchHeaders(event.Headers) {
		return false
	}
	if p.appFilter == nil {
		return true
	}
	if envelope == nil || envelope.Packet() == nil {
		return false
	}
	if matcher, ok := p.appFilter.(capturepolicy.SelectionProofMatcher); ok {
		matched, _, proof := matcher.MatchPacketWithSelectionProof(envelope.Packet())
		current, _ := matcher.CurrentSelection(proof)
		return matched && current
	}
	return p.appFilter.MatchPacket(envelope.Packet())
}

// observeNativeSIP is serialized with retirement by eventMu. The caller also
// holds mu while reading and replacing the exact native call state.
func (p *Processor) observeNativeSIP(key string, state *callState, event sharedsip.Event, directlySelected bool, initial *nativeInitialClaims) (nativeSIPDecision, error) {
	decision := nativeSIPDecision{state: event.Method, observeSDP: event.ResponseCode < 300, observeMetadata: true, updateState: true}
	if p.config.ExternalDialogLifecycle {
		return decision, nil
	}
	if state.localSelectionClosed {
		return nativeSIPDecision{stateless: true}, nil
	}
	if p.nativeOriginRetiredLocked(key, event) {
		return nativeSIPDecision{stateless: true, retired: true}, nil
	}
	message := nativeDialogMessage(event)
	pending := state.completion
	if pending != nil && !p.config.ObservationClock.Now().Before(pending.deadline) {
		return nativeSIPDecision{stateless: true, retired: true}, nil
	}
	if pending != nil && pending.continuation == retainFailureACK {
		if transactionEvidence(event) && state.dialog.MatchesTerminalFailure(message) {
			return nativeSIPDecision{}, nil
		}
		return nativeSIPDecision{stateless: true, retired: true}, nil
	}
	if !transactionEvidence(event) || !state.dialog.Known() && (event.Method != "INVITE" || event.ToTag != "") {
		if state.dialog.Known() && lifecycleSIP(event) {
			if state.completion == nil && state.dialog.HasActiveDialog(message) && event.Method == "INVITE" &&
				event.CSeqMethod == "INVITE" && event.ViaBranch != "" && event.ReliableHeaderEvidence.Conflicts.CSeq {
				// The negotiated-media observer needs the conflict to apply its
				// failure policy. The selected dialog does not gain a transaction,
				// new direct media endpoints, or a refreshed lifecycle deadline.
				if err := p.retainConflictedInvite(state, event); err != nil {
					return nativeSIPDecision{}, err
				}
				return nativeSIPDecision{observeMetadata: true, uncertaintyOnly: true}, nil
			}
			return nativeSIPDecision{stateless: true}, nil
		}
		if state.dialog.Known() {
			return nativeSIPDecision{observeMetadata: false}, nil
		}
		// Old metadata can finish a legacy BYE. It cannot change a proven
		// transaction, and no response to CANCEL completes an INVITE.
		if event.ResponseCode >= 200 && event.CSeqMethod == "BYE" {
			decision.observeSDP = false
			decision.observeMetadata = false
			decision.legacyComplete = true
		}
		if event.Method == "CANCEL" || event.CSeqMethod == "CANCEL" {
			decision.updateState, decision.observeSDP = false, false
			decision.observeMetadata = false
		}
		return decision, nil
	}
	if pending != nil && pending.continuation == continueWithInvite && (event.Method != "INVITE" || directlySelected) &&
		state.dialog.AllowsRejectedRetry(message, maxNativeInviteAttempts) {
		if err := p.updateNativeDialog(key, state, message, dialog.Unchanged, initial, true); err != nil {
			return nativeSIPDecision{}, err
		}
		return nativeSIPDecision{stateless: true, signalingOnly: true}, nil
	}
	decision.change = state.dialog.Preview(message, maxNativeInviteAttempts, maxNativeDialogs)
	newInitial := decision.change == dialog.AttemptStarted && event.ToTag == ""
	if newInitial && state.dialog.Known() && (!state.dialog.HasInitialFromTag(event.FromTag) || !directlySelected) {
		return nativeSIPDecision{stateless: true}, nil
	}
	if decision.change == dialog.Rejected {
		if state.completion == nil && state.dialog.HasActiveDialog(message) && event.CSeqMethod == "INVITE" &&
			event.ResponseCode != 0 && state.matchesConflictedResponse(event) {
			return nativeSIPDecision{observeMetadata: true, uncertaintyOnly: true}, nil
		}
		return nativeSIPDecision{stateless: true}, nil
	}
	if decision.change == dialog.ByeObserved {
		return nativeSIPDecision{}, p.updateNativeDialog(key, state, message, decision.change, initial, false)
	}
	if state.dialog.MatchesFailureACK(message) {
		return nativeSIPDecision{}, nil
	}
	if pending != nil {
		pendingForkResponse := pending.continuation == continueWithForkAnswer && state.dialog.ResolvesPendingInvite(message)
		reopen := pending.continuation == continueWithInvite && newInitial && state.dialog.CanContinue(message) ||
			pendingForkResponse && decision.change == dialog.DialogConfirmed
		if !reopen {
			if pendingForkResponse && message.Status >= 300 {
				return nativeSIPDecision{observeMetadata: true}, p.updateNativeDialog(key, state, message, decision.change, initial, false)
			}
			if knownNativeSignaling(state, event, message) {
				return nativeSIPDecision{}, nil
			}
			return nativeSIPDecision{stateless: true}, nil
		}
	}
	if decision.change == dialog.Unchanged && lifecycleSIP(event) {
		if !knownNativeSignaling(state, event, message) {
			return nativeSIPDecision{stateless: true}, nil
		}
		return nativeSIPDecision{observeMetadata: event.CSeqMethod == "INVITE" && state.dialog.MatchesPendingInvite(message)}, nil
	}
	if decision.change == dialog.Unchanged && state.dialog.Known() {
		active := state.dialog.HasActiveDialog(message)
		early := state.dialog.HasEarlyDialog(message)
		// The bridge separately validates its own reliable provisional linkage.
		// The local endpoint registry needs the observed offer as well when the
		// answer arrives before any dialog has been confirmed.
		if event.CSeqMethod == "PRACK" && (active || state.dialog.Pending() && state.dialog.HasInitialFromTag(event.FromTag)) {
			return nativeSIPDecision{observeMetadata: true, observeSDP: state.matchesEarlyAnswer(event)}, nil
		}
		if !active && !early {
			return nativeSIPDecision{stateless: true}, nil
		}
		if !active {
			return nativeSIPDecision{observeMetadata: true, observeSDP: event.CSeqMethod == "UPDATE" && event.ResponseCode < 300}, nil
		}
	}
	if state.dialog.Known() {
		decision.state = state.info.State
	}
	if decision.change == dialog.AttemptProgress && !p.config.DeferSDPAssociations {
		if err := p.retainEarlyOffer(state, event, message); err != nil {
			return nativeSIPDecision{}, err
		}
	}
	if err := p.updateNativeDialog(key, state, message, decision.change, initial, false); err != nil {
		return nativeSIPDecision{}, err
	}
	if pending != nil {
		state.cancelCompletion()
	}
	switch decision.change {
	case dialog.AttemptStarted, dialog.AttemptProgress:
		if state.dialog.Active() {
			decision.state = "ACTIVE"
		} else {
			decision.state = "INVITE"
		}
	case dialog.DialogConfirmed, dialog.AttemptAccepted:
		decision.state = "ACTIVE"
	case dialog.DialogEnded, dialog.AttemptResolved:
		decision.state = state.info.State
		if decision.change == dialog.DialogEnded && !state.dialog.Active() && state.dialog.Pending() {
			decision.state = "INVITE"
		}
		decision.observeSDP = false
		decision.observeMetadata = decision.change == dialog.AttemptResolved
	case dialog.AttemptsExhausted:
		decision.state = "FAILED"
		if event.ResponseCode == 487 {
			decision.state = "CANCELLED"
		}
		decision.observeSDP = false
		window := state.dialog.ContinuationWindow(p.config.CompletionGrace, p.config.SIPRetryWindow, p.config.SIPDiversionWindow)
		continuation := continueWithInvite
		if window <= 0 {
			decision.releaseMedia = true
			decision.observeMetadata = false
			if state.dialog.CanRetainFailureACK() {
				window, continuation = p.config.CompletionGrace, retainFailureACK
			}
		}
		decision.complete = p.prepareNativeCompletion(key, state, window, continuation)
	case dialog.DialogsExhausted, dialog.DialogsDraining:
		decision.state = "ENDED"
		decision.observeSDP = false
		decision.observeMetadata = false
		continuation := noContinuation
		if decision.change == dialog.DialogsDraining {
			continuation = continueWithForkAnswer
		}
		decision.complete = p.prepareNativeCompletion(key, state, p.config.CompletionGrace, continuation)
	}
	return decision, nil
}

func knownNativeSignaling(state *callState, event sharedsip.Event, message dialog.Message) bool {
	if event.CSeqMethod == "CANCEL" {
		// CANCEL has the original request's branch and number; an early
		// response may also include the To tag assigned by the peer.
		message.Status = 100
		return state.dialog.MatchesInvite(message)
	}
	return state.dialog.MatchesInvite(message) || state.dialog.HasDialog(message)
}

func (p *Processor) updateNativeDialog(key string, state *callState, message dialog.Message, change dialog.Change, initial *nativeInitialClaims, signalingOnly bool) error {
	if change == dialog.Unchanged && !signalingOnly {
		return nil
	}
	// Copy on growth while the old claim is live. Reserve both backing arrays
	// and the maximum allocation for their added entry before cloning.
	newOrigin := change == dialog.AttemptStarted && state.origin == nil
	if newOrigin && initial.origin == nil {
		if err := initial.reserve(key, message); err != nil {
			return err
		}
	}
	var claim *sipretention.Lease
	if newOrigin && initial.dialog != nil {
		claim, initial.dialog = initial.dialog, nil
	} else {
		var err error
		claim, err = p.config.SIPRetention.TryReserve(0, nativeDialogCost(state.dialog, message))
		if err != nil {
			return err
		}
	}
	next := state.dialog.Clone()
	if signalingOnly {
		next.ObserveRejectedRetry(message, maxNativeInviteAttempts)
	} else {
		next.Observe(message, maxNativeInviteAttempts, maxNativeDialogs)
	}
	if err := claim.Resize(0, uint64(next.RetainedBytes())); err != nil {
		claim.Release()
		return err
	}
	state.dialogRetention.Release()
	state.dialog, state.dialogRetention = next, claim
	if newOrigin {
		state.origin, initial.origin = initial.origin, nil
	}
	return nil
}

func nativeDialogCost(state dialog.State, message dialog.Message) uint64 {
	return uint64(2 * (state.RetainedBytes() + len(message.Branch) + len(message.FromTag) + len(message.ToTag) + 128))
}

type nativeInviteConflict struct {
	from, to, branch [32]byte
	minimum, maximum uint64
	final            bool
}

func nativeConflictIdentity(event sharedsip.Event) nativeInviteConflict {
	return nativeInviteConflict{from: sha256.Sum256([]byte(event.FromTag)), to: sha256.Sum256([]byte(event.ToTag)),
		branch: sha256.Sum256([]byte(event.ViaBranch))}
}

func (p *Processor) retainConflictedInvite(state *callState, event sharedsip.Event) error {
	if !event.ReliableHeaderEvidence.CSeqBoundsValid || len(state.inviteConflicts) >= maxNativeInviteAttempts {
		return nil
	}
	conflict := nativeConflictIdentity(event)
	conflict.minimum = uint64(event.ReliableHeaderEvidence.CSeqMin)
	conflict.maximum = uint64(event.ReliableHeaderEvidence.CSeqMax)
	for _, known := range state.inviteConflicts {
		known.final = false
		if known == conflict {
			return nil
		}
	}
	claim, err := p.config.SIPRetention.TryReserve(0, uint64(len(state.inviteConflicts)+1)*uint64(unsafe.Sizeof(conflict)))
	if err != nil {
		return err
	}
	records := make([]nativeInviteConflict, len(state.inviteConflicts)+1)
	copy(records, state.inviteConflicts)
	records[len(records)-1] = conflict
	state.inviteConflictsRetention.Release()
	state.inviteConflicts, state.inviteConflictsRetention = records, claim
	return nil
}

func (s *callState) matchesConflictedResponse(event sharedsip.Event) bool {
	identity := nativeConflictIdentity(event)
	for i := range s.inviteConflicts {
		conflict := &s.inviteConflicts[i]
		if conflict.final || conflict.from != identity.from || conflict.to != identity.to || conflict.branch != identity.branch ||
			(event.CSeqNumber != conflict.minimum && event.CSeqNumber != conflict.maximum) {
			continue
		}
		conflict.final = event.ResponseCode >= 200
		return true
	}
	return false
}

type nativeEarlyOffer struct {
	invite dialog.Message
	rseq   uint32
}

func (s *callState) matchesEarlyAnswer(event sharedsip.Event) bool {
	if event.Method != "PRACK" || event.ResponseCode != 0 {
		return false
	}
	proof := sharedsip.ParseReliableHeadersWithEvidence(event.Headers, event.ReliableHeaderEvidence)
	if !proof.RAckValid {
		return false
	}
	for _, offer := range s.earlyOffers {
		if offer.rseq == proof.RAckRSeq && offer.invite.CSeq == uint64(proof.RAckCSeq) &&
			offer.invite.FromTag == event.FromTag && offer.invite.ToTag == event.ToTag && s.dialog.MatchesPendingInvite(offer.invite) {
			return true
		}
	}
	return false
}

func (p *Processor) retainEarlyOffer(state *callState, event sharedsip.Event, invite dialog.Message) error {
	if len(event.SDP) == 0 || event.ToTag == "" {
		return nil
	}
	proof := sharedsip.ParseReliableHeadersWithEvidence(event.Headers, event.ReliableHeaderEvidence)
	if !proof.ResponseValid {
		return nil
	}
	for _, offer := range state.earlyOffers {
		if offer.rseq == proof.RSeq && offer.invite.CSeq == invite.CSeq && offer.invite.Branch == invite.Branch &&
			offer.invite.FromTag == invite.FromTag && offer.invite.ToTag == invite.ToTag {
			return nil
		}
	}
	if len(state.earlyOffers) >= maxNativeDialogs {
		return nil
	}
	// Retain only the reliable linkage, without storing the offer body.
	cost := uint64(len(state.earlyOffers)+1)*uint64(unsafe.Sizeof(nativeEarlyOffer{})) +
		uint64(len(invite.Branch)+len(invite.FromTag)+len(invite.ToTag))
	for _, offer := range state.earlyOffers {
		cost += uint64(len(offer.invite.Branch) + len(offer.invite.FromTag) + len(offer.invite.ToTag))
	}
	claim, err := p.config.SIPRetention.TryReserve(0, cost)
	if err != nil {
		return err
	}
	// Method tokens are unnecessary for matching the saved INVITE attempt.
	invite.Method, invite.CSeqMethod = "", ""
	invite.Branch, invite.FromTag, invite.ToTag = strings.Clone(invite.Branch), strings.Clone(invite.FromTag), strings.Clone(invite.ToTag)
	offers := make([]nativeEarlyOffer, len(state.earlyOffers)+1)
	copy(offers, state.earlyOffers)
	offers[len(offers)-1] = nativeEarlyOffer{invite: invite, rseq: proof.RSeq}
	state.earlyOfferRetention.Release()
	state.earlyOffers, state.earlyOfferRetention = offers, claim
	return nil
}

type nativeInitialClaims struct {
	owner  *sipretention.Owner
	dialog *sipretention.Lease
	origin *nativeInviteOrigin
}

func (c *nativeInitialClaims) release() {
	c.dialog.Release()
	if c.origin != nil {
		c.origin.retention.Release()
	}
}

func (c *nativeInitialClaims) reserve(key string, message dialog.Message) error {
	var err error
	c.dialog, err = c.owner.TryReserve(0, nativeDialogCost(dialog.State{}, message))
	if err != nil {
		return err
	}
	// Admission reserves the future tombstone before accepting a new origin.
	claim, err := c.owner.TryReserve(0, uint64(unsafe.Sizeof(nativeInviteOrigin{}))+96)
	if err != nil {
		return err
	}
	c.origin = &nativeInviteOrigin{scope: sha256.Sum256([]byte(key)), from: sha256.Sum256([]byte(message.FromTag)), retention: claim}
	return nil
}

type nativeInviteOrigin struct {
	scope, from [32]byte
	expires     time.Time
	clockKnown  bool
	next        *nativeInviteOrigin
	retention   *sipretention.Lease
}

func (p *Processor) nativeOriginRetiredLocked(key string, event sharedsip.Event) bool {
	if len(p.retiredOrigins) == 0 {
		return false
	}
	origin := p.retiredOrigins[sha256.Sum256([]byte(key))]
	if origin == nil {
		return false
	}
	if !transactionEvidence(event) && lifecycleSIP(event) {
		return true
	}
	from, to := sha256.Sum256([]byte(event.FromTag)), sha256.Sum256([]byte(event.ToTag))
	for ; origin != nil; origin = origin.next {
		if origin.from == from || origin.from == to {
			return true
		}
	}
	return false
}

func (p *Processor) retireNativeOriginLocked(state *callState, now time.Time) {
	origin := state.origin
	if origin == nil {
		return
	}
	origin.expires = now.Add(p.config.CallTimeout)
	origin.clockKnown = p.config.ObservationClock.Known()
	if p.retiredOrigins == nil {
		p.retiredOrigins = make(map[[32]byte]*nativeInviteOrigin)
	}
	origin.next = p.retiredOrigins[origin.scope]
	p.retiredOrigins[origin.scope] = origin
	state.origin = nil
}

func (p *Processor) expireNativeOriginsLocked(now time.Time) {
	if len(p.retiredOrigins) == 0 {
		return
	}
	clockKnown := p.config.ObservationClock.Known()
	for key, head := range p.retiredOrigins {
		for position := &head; *position != nil; {
			origin := *position
			if !origin.clockKnown {
				if clockKnown {
					origin.expires, origin.clockKnown = now.Add(p.config.CallTimeout), true
				}
				position = &origin.next
				continue
			}
			if now.Before(origin.expires) {
				position = &origin.next
				continue
			}
			*position = origin.next
			origin.retention.Release()
		}
		if head == nil {
			delete(p.retiredOrigins, key)
		} else {
			p.retiredOrigins[key] = head
		}
	}
}

func (s *callState) cancelCompletion() {
	if s.completion != nil && s.completion.wakeup != nil {
		s.completion.wakeup.Stop()
	}
	s.completion = nil
}

func (p *Processor) prepareNativeCompletion(key string, state *callState, window time.Duration, continuation scopedContinuation) func() {
	if window <= 0 {
		continuation = noContinuation
	}
	completion := &scopedCompletion{deadline: p.config.ObservationClock.Now().Add(window), reason: callregistry.EndCompleted, continuation: continuation}
	state.completion = completion
	lifetime := state.info.Lifetime
	return func() { p.armNativeCompletion(key, lifetime, completion) }
}

func (p *Processor) armNativeCompletion(key string, lifetime callregistry.Lifetime, completion *scopedCompletion) {
	p.eventMu.Lock()
	p.mu.Lock()
	state := p.calls[key]
	if p.janitorClosed || state == nil || state.info.Lifetime != lifetime || state.completion != completion || completion.armed {
		p.mu.Unlock()
		p.eventMu.Unlock()
		return
	}
	completion.armed = true
	delay := completion.deadline.Sub(p.config.ObservationClock.Now())
	if delay > 0 && !p.config.ObservationClock.Replay() {
		completion.wakeup = time.AfterFunc(delay, func() { p.finishCompletionIfDue(key, lifetime, completion) })
	}
	call, handler := state.info, p.nativeCompletionHandler
	p.mu.Unlock()
	p.eventMu.Unlock()
	if completion.continuation == noContinuation || completion.continuation == retainFailureACK {
		p.registry.NotifyCallCompleting(key, lifetime)
		if handler != nil && completion.continuation == noContinuation {
			handler(call, completion.reason)
		}
	}
	if delay <= 0 {
		p.finishCompletionIfDue(key, lifetime, completion)
	}
}
