// Package dialog tracks INVITE attempts and confirmed SIP dialogs within one
// already scoped call lifetime. Its caller owns selection and expiry.
package dialog

import (
	"slices"
	"strings"
	"time"
)

type Message struct {
	Method, CSeqMethod string
	CSeq               uint64
	Branch             string
	FromTag, ToTag     string
	Status             uint32
}

type Change uint8

const (
	Unchanged Change = iota
	AttemptStarted
	AttemptProgress
	AttemptAccepted
	AttemptResolved
	DialogConfirmed
	DialogEnded
	AttemptsExhausted
	DialogsExhausted
	DialogsDraining
	ByeObserved
	Rejected
)

type attempt struct {
	branch, from, to, failureTag string
	cseq                         uint64
	final                        uint32
}

type tags struct{ first, second string }

type earlyDialog struct {
	from, to, branch string
	cseq             uint64
}

type byeObservation struct {
	dialog int
	branch string
	cseq   uint64
	final  uint32
}

type confirmed struct {
	tags
	byeBranch             string
	byeCSeq               uint64
	byeFirst              bool
	byeFinal              uint32
	firstCSeq, secondCSeq uint64
	initialCSeq           uint64
	initialFromFirst      bool
}

func (d confirmed) ended() bool { return d.byeBranch != "" }

type State struct {
	attempts        []attempt
	dialogs         []confirmed
	early           []earlyDialog
	byeAliases      []byeObservation
	failure         initialFailure
	rejectedRetries []rejectedRetry
}

func (s State) Clone() State {
	return State{attempts: slices.Clone(s.attempts), dialogs: slices.Clone(s.dialogs),
		early: slices.Clone(s.early), byeAliases: slices.Clone(s.byeAliases), failure: s.failure,
		rejectedRetries: slices.Clone(s.rejectedRetries)}
}

type initialFailure struct {
	from, tag, branch string
	cseq              uint64
	status            uint32
}

type continuationRule uint8

const (
	closeOnFailure continuationRule = iota
	allowDiversion
	allowRetry
	requireNewSequence
)

func inviteContinuationRule(status uint32) continuationRule {
	if status >= 300 && status < 400 {
		return allowDiversion
	}
	switch status {
	case 408, 480, 486, 487, 500, 504, 603:
		return allowDiversion
	case 401, 407, 415, 420, 421, 422, 484, 488:
		return requireNewSequence
	case 503:
		return allowRetry
	default:
		return closeOnFailure
	}
}

// ContinuationWindow uses the configured diversion duration or inherited
// grace for a route change, and the retry window for a retryable failure.
func (s State) ContinuationWindow(grace, retry, diversion time.Duration) time.Duration {
	switch inviteContinuationRule(s.failure.status) {
	case allowDiversion:
		if diversion > 0 {
			return diversion
		}
		return grace
	case allowRetry, requireNewSequence:
		return retry
	default:
		return 0
	}
}

func (s State) CanRetainFailureACK() bool { return s.failure.tag != "" }

// MatchesTerminalFailure accepts only the closing response and its ACK.
func (s State) MatchesTerminalFailure(m Message) bool {
	f := s.failure
	if f.tag == "" || m.FromTag != f.from || m.ToTag != f.tag || m.CSeq != f.cseq || m.Branch != f.branch {
		return false
	}
	return m.CSeqMethod == "INVITE" && m.Status == f.status || m.CSeqMethod == "ACK" && s.MatchesFailureACK(m)
}

// CanContinue checks transaction evidence. The owner still checks current
// selection and its observation-clock deadline before accepting the INVITE.
func (s State) CanContinue(m Message) bool {
	failure := s.failure
	if m.Status != 0 || m.Method != "INVITE" || m.FromTag != failure.from || m.ToTag != "" || m.Branch == "" || s.MatchesInvite(m) {
		return false
	}
	switch inviteContinuationRule(failure.status) {
	case allowDiversion, allowRetry:
		return m.CSeq >= failure.cseq
	case requireNewSequence:
		return m.CSeq > failure.cseq
	default:
		return false
	}
}

// ResolvesPendingInvite proves a final response to an observed initial branch.
func (s State) ResolvesPendingInvite(m Message) bool {
	index := s.inviteIndex(m)
	return m.Status >= 200 && m.CSeqMethod == "INVITE" && index >= 0 && s.attempts[index].to == "" && s.attempts[index].final == 0
}

func (s State) Active() bool {
	for _, entry := range s.dialogs {
		if !entry.ended() {
			return true
		}
	}
	return false
}

func (s State) Pending() bool {
	for _, entry := range s.attempts {
		if entry.to == "" && entry.final == 0 {
			return true
		}
	}
	return false
}

func (s State) Known() bool { return len(s.attempts) != 0 }

func (s State) HasInitialFromTag(tag string) bool {
	return tag != "" && slices.ContainsFunc(s.attempts, func(a attempt) bool { return a.to == "" && a.from == tag })
}

func (s State) MatchesInvite(m Message) bool { return s.inviteIndex(m) >= 0 }

func (s State) MatchesPendingInvite(m Message) bool {
	index := s.inviteIndex(m)
	return index >= 0 && s.attempts[index].final == 0
}

func (s State) RepeatsInviteFailure(m Message) bool {
	index := s.inviteIndex(m)
	return index >= 0 && m.Status >= 300 && s.attempts[index].final == m.Status
}

func (s State) HasDialog(m Message) bool { return s.dialogIndex(m) >= 0 }

func (s State) HasActiveDialog(m Message) bool {
	index := s.dialogIndex(m)
	return index >= 0 && !s.dialogs[index].ended()
}

func (s State) HasEndedDialog(m Message) bool {
	index := s.dialogIndex(m)
	return index >= 0 && s.dialogs[index].ended()
}

func (s State) HasEarlyDialog(m Message) bool {
	return slices.ContainsFunc(s.early, func(d earlyDialog) bool {
		if (d.from != m.FromTag || d.to != m.ToTag) && (d.from != m.ToTag || d.to != m.FromTag) {
			return false
		}
		return s.MatchesPendingInvite(Message{FromTag: d.from, ToTag: d.to, CSeq: d.cseq, Branch: d.branch, Status: 100})
	})
}

func (s State) MatchesFailureACK(m Message) bool {
	if m.Method != "ACK" || m.CSeqMethod != "ACK" || m.Status != 0 || m.ToTag == "" {
		return false
	}
	// An ACK to a failure uses the request branch and the final response tag.
	m.Status = 100
	index := s.inviteIndex(m)
	return index >= 0 && s.attempts[index].final >= 300 && s.attempts[index].failureTag == m.ToTag
}

func (s State) MatchesACK(m Message) bool {
	if s.MatchesFailureACK(m) {
		return true
	}
	index := s.dialogIndex(m)
	if index < 0 || s.dialogs[index].ended() || m.CSeq == 0 {
		return false
	}
	entry := s.dialogs[index]
	if m.FromTag == entry.first {
		return entry.firstCSeq == m.CSeq
	}
	return entry.secondCSeq == m.CSeq
}

func (d *confirmed) rememberAnswer(m Message) {
	if m.FromTag == d.first {
		d.firstCSeq = max(m.CSeq, d.firstCSeq)
	} else {
		d.secondCSeq = max(m.CSeq, d.secondCSeq)
	}
}

func (s State) inviteIndex(m Message) int {
	if m.CSeq == 0 || m.Branch == "" {
		return -1
	}
	return slices.IndexFunc(s.attempts, func(a attempt) bool {
		return a.cseq == m.CSeq && a.branch == m.Branch && a.from == m.FromTag &&
			(a.to == m.ToTag || m.Status != 0 && a.to == "")
	})
}

func dialogTags(m Message) tags {
	first, second := m.FromTag, m.ToTag
	if first > second {
		first, second = second, first
	}
	return tags{first, second}
}

func (s State) dialogIndex(m Message) int {
	key := dialogTags(m)
	if key.first == "" || key.first == key.second {
		return -1
	}
	return slices.IndexFunc(s.dialogs, func(d confirmed) bool { return d.tags == key })
}

// Observe changes only the state supported by the message's transaction or
// dialog evidence. Duplicate observations keep the current decision intact.
func (s *State) Observe(m Message, maxAttempts, maxDialogs int) Change {
	return s.observe(m, maxAttempts, maxDialogs, true)
}

// Preview reports the disposition without changing the state.
func (s State) Preview(m Message, maxAttempts, maxDialogs int) Change {
	return s.observe(m, maxAttempts, maxDialogs, false)
}

func (s *State) observe(m Message, maxAttempts, maxDialogs int, apply bool) Change {
	switch {
	case m.Status == 0 && m.Method == "INVITE":
		if m.CSeq == 0 || m.Branch == "" || m.CSeqMethod != "" && m.CSeqMethod != "INVITE" {
			return Rejected
		}
		if s.MatchesInvite(m) {
			return Unchanged
		}
		if m.ToTag != "" {
			index := s.dialogIndex(m)
			if index < 0 || s.dialogs[index].ended() {
				return Rejected
			}
		}
		return s.observeInviteRequest(m, maxAttempts, maxDialogs, apply)
	case m.Status != 0 && m.CSeqMethod == "INVITE":
		return s.observeInviteResponse(m, maxDialogs, apply)
	case m.Status == 0 && m.Method == "BYE" || m.Status >= 200 && m.CSeqMethod == "BYE":
		index := s.dialogIndex(m)
		if index < 0 || m.CSeq == 0 || m.Branch == "" || m.CSeqMethod != "" && m.CSeqMethod != "BYE" {
			return Rejected
		}
		entry := &s.dialogs[index]
		fromFirst := m.FromTag == entry.first
		if entry.ended() {
			if entry.byeFirst != fromFirst {
				return Rejected
			}
			return s.observeEndedBye(index, m, maxDialogs, apply)
		}
		if m.Status != 0 {
			return Rejected
		}
		lastInvite := entry.secondCSeq
		if fromFirst {
			lastInvite = entry.firstCSeq
		}
		if m.CSeq <= lastInvite {
			return Rejected
		}
		if apply {
			entry.byeBranch = strings.Clone(m.Branch)
			entry.byeCSeq = m.CSeq
			entry.byeFirst = fromFirst
		}
		for i, entry := range s.dialogs {
			if i != index && !entry.ended() {
				return DialogEnded
			}
		}
		if s.pendingOtherFork() {
			return DialogsDraining
		}
		return DialogsExhausted
	}
	return Unchanged
}

// A retry after an observed challenge supplies signaling for the ended dialog
// without scheduling a second completion.
func (s *State) observeEndedBye(index int, m Message, maxDialogs int, apply bool) Change {
	entry := &s.dialogs[index]
	if entry.byeBranch == m.Branch {
		return observeByeFinal(entry.byeCSeq, &entry.byeFinal, m, apply)
	}
	latest := entry.byeCSeq
	challenged := isByeChallenge(entry.byeFinal)
	for i := range s.byeAliases {
		alias := &s.byeAliases[i]
		if alias.dialog != index {
			continue
		}
		if alias.branch == m.Branch {
			return observeByeFinal(alias.cseq, &alias.final, m, apply)
		}
		if alias.cseq > latest {
			latest, challenged = alias.cseq, false
		}
		if alias.cseq == latest {
			challenged = challenged || isByeChallenge(alias.final)
		}
	}
	if m.Status != 0 || len(s.byeAliases) >= maxDialogs || m.CSeq != latest && (!challenged || m.CSeq-1 != latest) {
		return Rejected
	}
	if apply {
		s.byeAliases = append(s.byeAliases, byeObservation{dialog: index, branch: strings.Clone(m.Branch), cseq: m.CSeq})
	}
	return ByeObserved
}

func observeByeFinal(cseq uint64, final *uint32, m Message, apply bool) Change {
	if m.CSeq != cseq {
		return Rejected
	}
	if m.Status == 0 || *final != 0 {
		return Unchanged
	}
	if apply {
		*final = m.Status
	}
	return ByeObserved
}

func isByeChallenge(status uint32) bool { return status == 401 || status == 407 }

func (s *State) observeInviteRequest(m Message, maxAttempts, maxDialogs int, apply bool) Change {
	type inviteGroup struct {
		from, to string
		cseq     uint64
	}
	var groups []inviteGroup
	group := inviteGroup{from: m.FromTag, to: m.ToTag, cseq: m.CSeq}
	obsolete := func(a attempt) bool {
		return m.ToTag != "" && a.from == m.FromTag && a.to == m.ToTag && a.cseq < m.CSeq && a.final != 0
	}
	retained := 0
	for _, a := range s.attempts {
		if a.from == m.FromTag && a.to == m.ToTag && a.cseq > m.CSeq {
			return Rejected
		}
		if obsolete(a) {
			continue
		}
		retained++
		if a.final == 0 {
			key := inviteGroup{from: a.from, to: a.to, cseq: a.cseq}
			if !slices.Contains(groups, key) {
				groups = append(groups, key)
			}
		}
	}
	// Account for one INVITE sequence across observations while retaining the
	// independent result of each branch under a separate finite limit.
	if retained >= maxAttempts+maxDialogs-1 || len(groups) >= maxAttempts && !slices.Contains(groups, group) {
		return Rejected
	}
	if apply {
		s.attempts = slices.DeleteFunc(s.attempts, obsolete)
		s.attempts = append(s.attempts, attempt{branch: strings.Clone(m.Branch), from: strings.Clone(m.FromTag), to: strings.Clone(m.ToTag), cseq: m.CSeq})
		if m.ToTag == "" {
			s.failure = initialFailure{}
			s.rejectedRetries = nil
		}
	}
	return AttemptStarted
}

// An unconfirmed observation of an INVITE sequence that already established
// a dialog can be a hop whose final response was missed. Only evidence of a
// distinct provisional dialog keeps that sequence pending after the last BYE.
func (s State) pendingOtherFork() bool {
	for _, a := range s.attempts {
		if a.to != "" || a.final != 0 {
			continue
		}
		answered := slices.ContainsFunc(s.dialogs, func(d confirmed) bool {
			return d.initialCSeq == a.cseq && (d.initialFromFirst && d.first == a.from || !d.initialFromFirst && d.second == a.from)
		})
		if !answered || slices.ContainsFunc(s.early, func(d earlyDialog) bool {
			return d.from == a.from && d.cseq == a.cseq && d.branch == a.branch && !s.HasDialog(Message{FromTag: d.from, ToTag: d.to})
		}) {
			return true
		}
	}
	return false
}

func (s *State) observeInviteResponse(m Message, maxDialogs int, apply bool) Change {
	index := s.inviteIndex(m)
	if index < 0 {
		return Rejected
	}
	entry := &s.attempts[index]
	switch {
	case m.Status < 200:
		if entry.final == 0 {
			if apply && entry.to == "" && m.Status > 100 && m.ToTag != "" && m.ToTag != m.FromTag && len(s.early) < maxDialogs {
				early := earlyDialog{from: entry.from, to: m.ToTag, cseq: entry.cseq, branch: entry.branch}
				if !slices.Contains(s.early, early) {
					early.to = strings.Clone(early.to)
					s.early = append(s.early, early)
				}
			}
			return AttemptProgress
		}
	case m.Status < 300:
		if entry.final >= 300 {
			return Rejected
		}
		if m.FromTag == "" || m.ToTag == "" || m.FromTag == m.ToTag {
			return Rejected
		}
		if existing := s.dialogIndex(m); existing >= 0 {
			if s.dialogs[existing].ended() {
				return Rejected
			}
			if entry.final == 0 {
				if apply {
					s.resolveInvite(entry, m.Status)
					s.dialogs[existing].rememberAnswer(m)
				}
				return AttemptAccepted
			}
			return Unchanged
		}
		if len(s.dialogs) >= maxDialogs {
			return Rejected
		}
		if apply {
			key := dialogTags(m)
			next := confirmed{tags: tags{strings.Clone(key.first), strings.Clone(key.second)},
				initialCSeq: m.CSeq, initialFromFirst: m.FromTag == key.first}
			next.rememberAnswer(m)
			s.dialogs = append(s.dialogs, next)
			s.resolveInvite(entry, m.Status)
		}
		return DialogConfirmed
	case entry.final == 0:
		if apply {
			s.resolveInvite(entry, m.Status)
			entry.failureTag = strings.Clone(m.ToTag)
		}
		if entry.to != "" || s.Active() {
			return AttemptResolved
		}
		for i, other := range s.attempts {
			if i != index && other.to == "" && other.final == 0 {
				return AttemptResolved
			}
		}
		if apply {
			s.failure = initialFailure{from: entry.from, tag: entry.failureTag, branch: entry.branch, cseq: entry.cseq, status: m.Status}
		}
		return AttemptsExhausted
	}
	return Unchanged
}

func (s *State) resolveInvite(a *attempt, status uint32) {
	a.final = status
	if a.to == "" {
		s.early = slices.DeleteFunc(s.early, func(d earlyDialog) bool {
			return d.from == a.from && d.cseq == a.cseq && d.branch == a.branch
		})
	}
}

// RetainedBytes includes both owned tag/branch strings and slice backing
// storage. Callers with a shared retention budget can charge this to the owner.
func (s State) RetainedBytes() int {
	cost := 80*cap(s.attempts) + 96*cap(s.dialogs) + 56*cap(s.early) + 40*cap(s.byeAliases) + 64*cap(s.rejectedRetries)
	for _, entry := range s.rejectedRetries {
		cost += len(entry.branch) + len(entry.peer) + len(entry.byeBranch)
	}
	for _, entry := range s.attempts {
		cost += len(entry.branch) + len(entry.from) + len(entry.to) + len(entry.failureTag)
	}
	for _, entry := range s.early {
		cost += len(entry.to)
	}
	for _, entry := range s.byeAliases {
		cost += len(entry.branch)
	}
	for _, entry := range s.dialogs {
		cost += len(entry.first) + len(entry.second) + len(entry.byeBranch)
	}
	return cost
}
