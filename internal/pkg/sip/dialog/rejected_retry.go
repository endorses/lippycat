package dialog

import "strings"

// rejectedRetry holds transaction evidence solely for signaling delivery.
type rejectedRetry struct {
	branch, peer, byeBranch string
	byeCSeq                 uint64
	final                   uint32
	byeFromOrigin           bool
}

func (s State) AllowsRejectedRetry(m Message, limit int) bool {
	return s.observeRejectedRetry(m, limit, false)
}

// ObserveRejectedRetry records related SIP without changing the call's
// accepted dialogue or the failure that set its existing deadline.
func (s *State) ObserveRejectedRetry(m Message, limit int) bool {
	return s.observeRejectedRetry(m, limit, true)
}

func (s *State) observeRejectedRetry(m Message, limit int, apply bool) bool {
	failure := s.failure
	switch failure.status {
	case 401, 407, 422:
	default:
		return false
	}
	if m.Branch == "" || m.CSeq == 0 || m.Status == 0 && m.Method != m.CSeqMethod || s.MatchesFailureACK(m) {
		return false
	}
	if m.CSeqMethod == "INVITE" {
		if m.FromTag != failure.from || m.CSeq != failure.cseq || s.MatchesInvite(m) {
			return false
		}
		for i := range s.rejectedRetries {
			r := &s.rejectedRetries[i]
			if r.branch != m.Branch {
				continue
			}
			switch {
			case m.Status == 0:
				return m.ToTag == ""
			case m.Status < 200:
				return r.final == 0
			case r.final != 0:
				return r.final == m.Status && r.peer == m.ToTag
			case m.ToTag == "":
				return false
			}
			if apply {
				r.final, r.peer = m.Status, strings.Clone(m.ToTag)
			}
			return true
		}
		if m.Status != 0 || m.ToTag != "" || len(s.rejectedRetries) >= limit {
			return false
		}
		if apply {
			s.rejectedRetries = append(s.rejectedRetries, rejectedRetry{branch: strings.Clone(m.Branch)})
		}
		return true
	}

	var matched *rejectedRetry
	fromOrigin := m.FromTag == failure.from
	for i := range s.rejectedRetries {
		r := &s.rejectedRetries[i]
		if r.peer == "" {
			continue
		}
		forward := fromOrigin && m.ToTag == r.peer
		reverse := m.FromTag == r.peer && m.ToTag == failure.from
		var matches bool
		switch m.CSeqMethod {
		case "ACK":
			matches = forward && m.Status == 0 && m.CSeq == failure.cseq && (r.final < 300 || m.Branch == r.branch)
		case "BYE":
			if r.final >= 300 || !forward && !reverse {
				continue
			}
			if r.byeBranch != "" {
				matches = m.Branch == r.byeBranch && m.CSeq == r.byeCSeq && forward == r.byeFromOrigin
			} else {
				matches = m.Status == 0 && (!forward || m.CSeq > failure.cseq)
			}
		}
		if matches {
			if matched != nil {
				return false
			}
			matched = r
		}
	}
	if matched == nil {
		return false
	}
	if apply && m.CSeqMethod == "BYE" && matched.byeBranch == "" {
		matched.byeBranch, matched.byeCSeq, matched.byeFromOrigin = strings.Clone(m.Branch), m.CSeq, fromOrigin
	}
	return true
}
