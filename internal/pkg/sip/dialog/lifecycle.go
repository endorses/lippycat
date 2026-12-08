// Package dialog tracks INVITE attempts and confirmed SIP dialogs within one
// already scoped call lifetime. Its caller owns selection and expiry.
package dialog

import (
	"slices"
	"strings"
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
	Rejected
)

type attempt struct {
	branch, from, to string
	cseq             uint64
	final            uint32
}

type tags struct{ first, second string }

type confirmed struct {
	tags
	byeBranch             string
	byeCSeq               uint64
	byeFirst              bool
	firstCSeq, secondCSeq uint64
}

func (d confirmed) ended() bool { return d.byeBranch != "" }

type State struct {
	attempts []attempt
	dialogs  []confirmed
}

func (s State) Clone() State {
	return State{attempts: slices.Clone(s.attempts), dialogs: slices.Clone(s.dialogs)}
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

func (s State) MatchesACK(m Message) bool {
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
		for _, seen := range s.attempts {
			if seen.from == m.FromTag && seen.to == m.ToTag && (seen.cseq > m.CSeq || m.ToTag != "" && seen.cseq == m.CSeq) {
				return Rejected
			}
		}
		if len(s.attempts) >= maxAttempts {
			return Rejected
		}
		if apply {
			s.attempts = append(s.attempts, attempt{branch: strings.Clone(m.Branch), from: strings.Clone(m.FromTag), to: strings.Clone(m.ToTag), cseq: m.CSeq})
		}
		return AttemptStarted
	case m.Status != 0 && m.CSeqMethod == "INVITE":
		return s.observeInviteResponse(m, maxDialogs, apply)
	case m.Status == 0 && m.Method == "BYE" || m.Status >= 200 && m.CSeqMethod == "BYE":
		index := s.dialogIndex(m)
		if index < 0 || m.CSeq == 0 || m.Branch == "" || m.CSeqMethod != "" && m.CSeqMethod != "BYE" {
			return Rejected
		}
		entry := &s.dialogs[index]
		fromFirst := m.FromTag == entry.first
		if entry.ended() || m.Status != 0 {
			if entry.byeCSeq == m.CSeq && entry.byeBranch == m.Branch && entry.byeFirst == fromFirst {
				return Unchanged
			}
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
		if s.Pending() {
			return DialogEnded
		}
		return DialogsExhausted
	}
	return Unchanged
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
					entry.final = m.Status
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
			next := confirmed{tags: tags{strings.Clone(key.first), strings.Clone(key.second)}}
			next.rememberAnswer(m)
			s.dialogs = append(s.dialogs, next)
			entry.final = m.Status
		}
		return DialogConfirmed
	case entry.final == 0:
		if apply {
			entry.final = m.Status
		}
		if entry.to != "" || s.Active() {
			return AttemptResolved
		}
		for i, other := range s.attempts {
			if i != index && other.to == "" && other.final == 0 {
				return AttemptResolved
			}
		}
		return AttemptsExhausted
	}
	return Unchanged
}

// RetainedBytes includes both owned tag/branch strings and slice backing
// storage. Callers with a shared retention budget can charge this to the owner.
func (s State) RetainedBytes() int {
	cost := 64*cap(s.attempts) + 80*cap(s.dialogs)
	for _, entry := range s.attempts {
		cost += len(entry.branch) + len(entry.from) + len(entry.to)
	}
	for _, entry := range s.dialogs {
		cost += len(entry.first) + len(entry.second) + len(entry.byeBranch)
	}
	return cost
}
